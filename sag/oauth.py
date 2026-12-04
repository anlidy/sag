"""
OAuth 2.1 Authorization Server for server-agents-gateway (RFC 9728, RFC 8414, RFC 7591, RFC 7636, RFC 7009).
Pure Python 3.12 stdlib + SQLite. Designed for remote MCP clients such as Google Gemini Web Connectors.
"""

import base64
import hashlib
import hmac
import html
import json
import secrets
import time
import urllib.parse
from typing import Any, Dict, Optional, Tuple

from .config import config
from .db import append_audit, get_db_connection

_CSRF_NONCES: Dict[str, float] = {}
_CSRF_TTL_SECONDS = 600.0
_CSRF_MAX_ITEMS = 500
_ALLOWED_AUTH_METHODS = ("none", "client_secret_post", "client_secret_basic")


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _pkce_s256(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _is_valid_redirect_uri(uri: Any) -> bool:
    if not isinstance(uri, str) or not uri or len(uri) > 2048:
        return False
    parsed = urllib.parse.urlparse(uri)
    if parsed.fragment:
        return False
    if parsed.scheme == "https" and bool(parsed.netloc):
        return True
    if parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1"):
        return True
    return False


def _issue_csrf_nonce() -> str:
    now = time.time()
    expired = [k for k, exp in _CSRF_NONCES.items() if exp <= now]
    for k in expired:
        _CSRF_NONCES.pop(k, None)
    if len(_CSRF_NONCES) >= _CSRF_MAX_ITEMS:
        _CSRF_NONCES.clear()
    nonce = secrets.token_urlsafe(24)
    _CSRF_NONCES[nonce] = now + _CSRF_TTL_SECONDS
    return nonce


def _consume_csrf_nonce(nonce: str) -> bool:
    if not nonce:
        return False
    exp = _CSRF_NONCES.pop(nonce, None)
    return exp is not None and exp > time.time()


def _cleanup_expired(conn) -> None:
    now = time.time()
    conn.execute("DELETE FROM oauth_auth_codes WHERE expires_at < ? OR (used_at IS NOT NULL AND used_at < ?);", (now, now - 3600))
    conn.execute(
        "UPDATE oauth_tokens SET grace_response_json = NULL, grace_expires_at = NULL "
        "WHERE grace_expires_at IS NOT NULL AND grace_expires_at < ?;",
        (now,),
    )
    conn.execute("DELETE FROM oauth_tokens WHERE expires_at < ? AND (grace_expires_at IS NULL OR grace_expires_at < ?);", (now - 86400, now))


def protected_resource_metadata(base_url: str) -> Dict[str, Any]:
    base = base_url.rstrip("/")
    return {
        "resource": f"{base}/mcp",
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:tools"],
    }


def authorization_server_metadata(base_url: str) -> Dict[str, Any]:
    base = base_url.rstrip("/")
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "registration_endpoint": f"{base}/oauth/register",
        "revocation_endpoint": f"{base}/oauth/revoke",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": list(_ALLOWED_AUTH_METHODS),
        "scopes_supported": ["mcp:tools"],
    }


def www_authenticate_header(base_url: str) -> bytes:
    base = base_url.rstrip("/")
    return f'WWW-Authenticate: Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"\r\n'.encode("utf-8")


def register_client(payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
    if not isinstance(payload, dict):
        return 400, {"error": "invalid_client_metadata", "error_description": "Expected JSON object"}

    redirect_uris = payload.get("redirect_uris")
    if not isinstance(redirect_uris, list) or not redirect_uris or not all(_is_valid_redirect_uri(u) for u in redirect_uris):
        return 400, {
            "error": "invalid_redirect_uri",
            "error_description": "redirect_uris must be a non-empty list of https or localhost URIs without fragments",
        }

    auth_method = payload.get("token_endpoint_auth_method") or "none"
    if auth_method not in _ALLOWED_AUTH_METHODS:
        return 400, {
            "error": "invalid_client_metadata",
            "error_description": f"Unsupported token_endpoint_auth_method: {auth_method}",
        }

    client_name = str(payload.get("client_name") or "MCP Client")[:128]
    client_id = f"sagc_{secrets.token_hex(16)}"
    client_secret: Optional[str] = None
    client_secret_hash: Optional[str] = None
    if auth_method != "none":
        client_secret = f"sags_{secrets.token_urlsafe(32)}"
        client_secret_hash = _sha256_hex(client_secret)

    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    issued_at = int(time.time())
    with get_db_connection() as conn:
        conn.execute(
            """
            INSERT INTO oauth_clients (
                client_id, client_name, redirect_uris_json,
                token_endpoint_auth_method, client_secret_hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?);
            """,
            (client_id, client_name, json.dumps(redirect_uris), auth_method, client_secret_hash, now_iso),
        )

    resp: Dict[str, Any] = {
        "client_id": client_id,
        "client_id_issued_at": issued_at,
        "client_name": client_name,
        "redirect_uris": redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method,
    }
    if client_secret is not None:
        resp["client_secret"] = client_secret
        resp["client_secret_expires_at"] = 0
    return 201, resp


def _load_client(conn, client_id: str) -> Optional[Dict[str, Any]]:
    row = conn.execute("SELECT * FROM oauth_clients WHERE client_id = ?;", (client_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["redirect_uris"] = json.loads(d["redirect_uris_json"])
    return d


def _validate_authorize_params(params: Dict[str, str]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    client_id = params.get("client_id", "").strip()
    redirect_uri = params.get("redirect_uri", "").strip()
    response_type = params.get("response_type", "").strip()
    code_challenge = params.get("code_challenge", "").strip()
    code_challenge_method = params.get("code_challenge_method", "").strip()

    if not client_id:
        return None, "Missing client_id"
    with get_db_connection() as conn:
        client = _load_client(conn, client_id)
    if not client:
        return None, "Unknown client_id"
    if not redirect_uri or redirect_uri not in client["redirect_uris"]:
        return None, "Invalid or unregistered redirect_uri"
    if response_type != "code":
        return None, "Unsupported response_type (expected 'code')"
    if not code_challenge or code_challenge_method != "S256":
        return None, "PKCE with code_challenge_method=S256 is required"
    return client, None


def render_authorize_page(params: Dict[str, str], error_message: str = "") -> Tuple[int, str]:
    client, err = _validate_authorize_params(params)
    if err:
        return 400, (
            "<!doctype html><html><head><meta charset='utf-8'><title>OAuth Error</title></head>"
            f"<body><h2>Invalid authorization request</h2><p>{html.escape(err)}</p></body></html>"
        )

    csrf = _issue_csrf_nonce()
    client_name = html.escape(client["client_name"])
    redirect_uri = html.escape(params["redirect_uri"])
    scope = html.escape(params.get("scope", "mcp:tools") or "mcp:tools")
    hidden_fields = []
    for k in ("client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method"):
        v = params.get(k, "")
        hidden_fields.append(f"<input type='hidden' name='{html.escape(k)}' value='{html.escape(v)}'>")
    hidden_fields.append(f"<input type='hidden' name='csrf_token' value='{html.escape(csrf)}'>")
    err_html = f"<p style='color:#c0392b;font-weight:600'>{html.escape(error_message)}</p>" if error_message else ""

    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Authorize Server Agents Gateway</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#0f172a; color:#e2e8f0; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; padding:16px; }}
    .card {{ background:#1e293b; border:1px solid #334155; border-radius:12px; padding:28px; max-width:440px; width:100%; box-shadow:0 12px 32px rgba(0,0,0,.4); }}
    h1 {{ margin:0 0 8px; font-size:20px; }}
    p.meta {{ color:#94a3b8; font-size:13px; word-break:break-all; margin:6px 0; }}
    label {{ display:block; margin-top:16px; font-size:13px; color:#cbd5e1; }}
    input[type=password] {{ width:100%; box-sizing:border-box; margin-top:6px; padding:10px 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#f8fafc; font-size:14px; }}
    .actions {{ display:flex; gap:10px; margin-top:20px; }}
    button {{ flex:1; padding:10px 14px; border-radius:8px; border:none; font-size:14px; font-weight:600; cursor:pointer; }}
    button.approve {{ background:#2563eb; color:#fff; }}
    button.deny {{ background:#334155; color:#e2e8f0; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize MCP Access</h1>
    <p class="meta"><strong>Client:</strong> {client_name}</p>
    <p class="meta"><strong>Redirect:</strong> {redirect_uri}</p>
    <p class="meta"><strong>Scope:</strong> {scope}</p>
    {err_html}
    <form method="POST" action="/oauth/authorize">
      {''.join(hidden_fields)}
      <label for="agent_token">Agent Bearer Token (<code>sag_*</code>)</label>
      <input id="agent_token" name="agent_token" type="password" autocomplete="off" placeholder="Paste an active agent token" required>
      <div class="actions">
        <button class="approve" type="submit" name="decision" value="approve">Approve</button>
        <button class="deny" type="submit" name="decision" value="deny" formnovalidate>Deny</button>
      </div>
    </form>
  </div>
</body>
</html>"""
    return 200, page


def _build_redirect(redirect_uri: str, query_params: Dict[str, str]) -> str:
    parsed = urllib.parse.urlparse(redirect_uri)
    existing = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    merged = existing + [(k, v) for k, v in query_params.items() if v != ""]
    return urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(merged)))


def handle_authorize_submit(form: Dict[str, str], static_auth_fn) -> Tuple[int, Optional[str], Optional[str]]:
    """
    Returns (status_code, redirect_location_or_None, html_body_or_None).
    """
    client, err = _validate_authorize_params(form)
    if err:
        return 400, None, render_authorize_page(form, err)[1]

    if not _consume_csrf_nonce(form.get("csrf_token", "")):
        return 400, None, render_authorize_page(form, "Session expired or invalid CSRF token. Please try again.")[1]

    state = form.get("state", "")
    redirect_uri = form["redirect_uri"]
    if form.get("decision") == "deny":
        loc = _build_redirect(redirect_uri, {"error": "access_denied", "state": state})
        return 302, loc, None

    raw_token = form.get("agent_token", "").strip()
    auth_res = static_auth_fn(raw_token)
    if not auth_res:
        return 400, None, render_authorize_page(form, "Invalid or revoked agent token.")[1]

    agent_id, role = auth_res
    code = secrets.token_urlsafe(32)
    code_hash = _sha256_hex(code)
    expires_at = time.time() + max(30, int(config.oauth_auth_code_ttl_seconds))
    scope = (form.get("scope") or "mcp:tools").strip()

    with get_db_connection() as conn:
        _cleanup_expired(conn)
        conn.execute(
            """
            INSERT INTO oauth_auth_codes (
                code_hash, client_id, agent_id, role, redirect_uri,
                code_challenge, scope, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (code_hash, client["client_id"], agent_id, role, redirect_uri, form["code_challenge"], scope, expires_at),
        )

    append_audit(
        agent_id=agent_id,
        tool_name="oauth_authorize",
        action_type="oauth_authorize",
        target=client["client_id"],
        reason=f"OAuth authorize for {client['client_name']}",
        status="SUCCESS",
        params={"client_id": client["client_id"], "scope": scope},
    )
    loc = _build_redirect(redirect_uri, {"code": code, "state": state})
    return 302, loc, None


def _extract_client_credentials(headers: Dict[str, str], form: Dict[str, str]) -> Tuple[str, Optional[str]]:
    auth = headers.get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
            if ":" in decoded:
                cid, csec = decoded.split(":", 1)
                return urllib.parse.unquote(cid), urllib.parse.unquote(csec)
        except Exception:
            pass
    return form.get("client_id", "").strip(), form.get("client_secret")


def _verify_client(conn, client_id: str, client_secret: Optional[str]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not client_id:
        return None, "Missing client_id"
    client = _load_client(conn, client_id)
    if not client:
        return None, "Unknown client_id"
    if client["token_endpoint_auth_method"] != "none":
        if not client_secret or not client["client_secret_hash"]:
            return None, "Missing client_secret"
        if not hmac.compare_digest(_sha256_hex(client_secret), client["client_secret_hash"]):
            return None, "Invalid client_secret"
    return client, None


def _issue_token_pair(conn, client_id: str, agent_id: str, role: str, scope: str) -> Dict[str, Any]:
    now = time.time()
    access_ttl = max(60, int(config.oauth_access_ttl_seconds))
    refresh_ttl = max(300, int(config.oauth_refresh_ttl_seconds))

    access_token = f"sagoa_{secrets.token_urlsafe(32)}"
    refresh_token = f"sagor_{secrets.token_urlsafe(32)}"

    conn.execute(
        """
        INSERT INTO oauth_tokens (
            token_hash, token_type, client_id, agent_id, role, scope, expires_at, created_at
        ) VALUES (?, 'access', ?, ?, ?, ?, ?, ?);
        """,
        (_sha256_hex(access_token), client_id, agent_id, role, scope, now + access_ttl, now),
    )
    conn.execute(
        """
        INSERT INTO oauth_tokens (
            token_hash, token_type, client_id, agent_id, role, scope, expires_at, created_at
        ) VALUES (?, 'refresh', ?, ?, ?, ?, ?, ?);
        """,
        (_sha256_hex(refresh_token), client_id, agent_id, role, scope, now + refresh_ttl, now),
    )

    resp: Dict[str, Any] = {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": access_ttl,
        "refresh_token": refresh_token,
    }
    if scope:
        resp["scope"] = scope
    return resp


def _agent_is_active(conn, agent_id: str) -> Optional[str]:
    row = conn.execute(
        "SELECT role, status FROM agent_credentials WHERE agent_id = ?;",
        (agent_id,),
    ).fetchone()
    if not row or row["status"] != "ACTIVE":
        return None
    return row["role"]


def handle_token_request(headers: Dict[str, str], form: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
    grant_type = form.get("grant_type", "").strip()
    client_id, client_secret = _extract_client_credentials(headers, form)

    with get_db_connection() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        _cleanup_expired(conn)

        client, err = _verify_client(conn, client_id, client_secret)
        if err:
            return 401, {"error": "invalid_client", "error_description": err}

        now = time.time()

        if grant_type == "authorization_code":
            code = form.get("code", "").strip()
            redirect_uri = form.get("redirect_uri", "").strip()
            code_verifier = form.get("code_verifier", "").strip()
            if not code or not redirect_uri or not code_verifier:
                return 400, {"error": "invalid_request", "error_description": "Missing code, redirect_uri, or code_verifier"}

            code_hash = _sha256_hex(code)
            row = conn.execute("SELECT * FROM oauth_auth_codes WHERE code_hash = ?;", (code_hash,)).fetchone()
            if not row:
                return 400, {"error": "invalid_grant", "error_description": "Invalid authorization code"}
            if row["used_at"] is not None:
                return 400, {"error": "invalid_grant", "error_description": "Authorization code already used"}
            if row["expires_at"] <= now:
                return 400, {"error": "invalid_grant", "error_description": "Authorization code expired"}
            if row["client_id"] != client["client_id"] or row["redirect_uri"] != redirect_uri:
                return 400, {"error": "invalid_grant", "error_description": "Client or redirect_uri mismatch"}

            try:
                expected_challenge = _pkce_s256(code_verifier)
            except UnicodeEncodeError:
                return 400, {"error": "invalid_grant", "error_description": "Invalid code_verifier encoding"}
            if not hmac.compare_digest(expected_challenge, row["code_challenge"]):
                return 400, {"error": "invalid_grant", "error_description": "PKCE verification failed"}

            active_role = _agent_is_active(conn, row["agent_id"])
            if active_role is None:
                return 400, {"error": "invalid_grant", "error_description": "Agent credential is no longer active"}

            conn.execute("UPDATE oauth_auth_codes SET used_at = ? WHERE code_hash = ?;", (now, code_hash))
            payload = _issue_token_pair(conn, client["client_id"], row["agent_id"], active_role, row["scope"])
            return 200, payload

        if grant_type == "refresh_token":
            raw_refresh = form.get("refresh_token", "").strip()
            if not raw_refresh:
                return 400, {"error": "invalid_request", "error_description": "Missing refresh_token"}

            rhash = _sha256_hex(raw_refresh)
            row = conn.execute(
                "SELECT * FROM oauth_tokens WHERE token_hash = ? AND token_type = 'refresh';",
                (rhash,),
            ).fetchone()
            if not row:
                return 400, {"error": "invalid_grant", "error_description": "Invalid refresh_token"}
            if row["client_id"] != client["client_id"]:
                return 400, {"error": "invalid_grant", "error_description": "Client mismatch"}
            if row["revoked_at"] is not None or row["expires_at"] <= now:
                return 400, {"error": "invalid_grant", "error_description": "Refresh token expired or revoked"}

            active_role = _agent_is_active(conn, row["agent_id"])
            if active_role is None:
                return 400, {"error": "invalid_grant", "error_description": "Agent credential is no longer active"}

            if row["rotated_at"] is not None:
                if row["grace_expires_at"] and now <= row["grace_expires_at"] and row["grace_response_json"]:
                    return 200, json.loads(row["grace_response_json"])
                # Reuse outside grace window: revoke all tokens for this client + agent
                conn.execute(
                    "UPDATE oauth_tokens SET revoked_at = ? WHERE client_id = ? AND agent_id = ? AND revoked_at IS NULL;",
                    (now, client["client_id"], row["agent_id"]),
                )
                return 400, {"error": "invalid_grant", "error_description": "Refresh token already rotated"}

            payload = _issue_token_pair(conn, client["client_id"], row["agent_id"], active_role, row["scope"])
            grace_sec = max(0, int(config.oauth_refresh_grace_seconds))
            grace_exp = now + grace_sec if grace_sec > 0 else None
            grace_json = json.dumps(payload) if grace_sec > 0 else None
            conn.execute(
                """
                UPDATE oauth_tokens
                SET rotated_at = ?, grace_response_json = ?, grace_expires_at = ?
                WHERE token_hash = ?;
                """,
                (now, grace_json, grace_exp, rhash),
            )
            return 200, payload

        return 400, {"error": "unsupported_grant_type", "error_description": f"Unsupported grant_type: {grant_type}"}


def handle_revoke_request(form: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
    raw_token = form.get("token", "").strip()
    if raw_token:
        now = time.time()
        with get_db_connection() as conn:
            conn.execute(
                "UPDATE oauth_tokens SET revoked_at = ?, grace_response_json = NULL, grace_expires_at = NULL WHERE token_hash = ?;",
                (now, _sha256_hex(raw_token)),
            )
    return 200, {"revoked": True}


def authenticate_oauth_token(token_clean: str) -> Optional[Tuple[str, str]]:
    if not token_clean:
        return None
    token_h = _sha256_hex(token_clean)
    now = time.time()
    with get_db_connection() as conn:
        row = conn.execute(
            """
            SELECT t.agent_id, c.role, c.status, t.expires_at, t.revoked_at
            FROM oauth_tokens t
            JOIN agent_credentials c ON c.agent_id = t.agent_id
            WHERE t.token_hash = ? AND t.token_type = 'access';
            """,
            (token_h,),
        ).fetchone()
        if not row:
            return None
        if row["status"] != "ACTIVE" or row["revoked_at"] is not None or row["expires_at"] <= now:
            return None
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        conn.execute(
            "UPDATE agent_credentials SET last_used_at = ? WHERE agent_id = ?;",
            (now_iso, row["agent_id"]),
        )
        return (row["agent_id"], row["role"])


def revoke_agent_oauth_tokens(agent_id: str) -> int:
    now = time.time()
    with get_db_connection() as conn:
        cur = conn.execute(
            "UPDATE oauth_tokens SET revoked_at = ?, grace_response_json = NULL, grace_expires_at = NULL "
            "WHERE agent_id = ? AND revoked_at IS NULL;",
            (now, agent_id),
        )
        return cur.rowcount
