"""Unit & integration tests for OAuth 2.1 and MCP tool annotations."""

import asyncio
import base64
import hashlib
import json
import os
import re
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from sag import auth as auth_mod
from sag import config as config_mod
from sag import db as db_mod
from sag import oauth as oauth_mod
from sag import server as server_mod
from sag.tools_spec import MCP_TOOLS_SPEC


def _pkce_pair():
    verifier = "test-verifier-" + ("a" * 40)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http(url: str, method: str = "GET", data: bytes = None, headers: dict = None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read().decode("utf-8", errors="replace")


class TestOAuthAndAnnotations(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmpdir.name) / "test_oauth.db")
        self._orig_db = config_mod.config.db_path
        self._orig_pub = config_mod.config.public_base_url
        self._orig_grace = config_mod.config.oauth_refresh_grace_seconds

        object.__setattr__(config_mod.config, "db_path", self.db_path)
        object.__setattr__(config_mod.config, "public_base_url", "https://gateway.example.test")
        object.__setattr__(config_mod.config, "oauth_refresh_grace_seconds", 300)
        db_mod.init_db()

        self.agent_token = auth_mod.issue_agent_token("cloud:gemini-test", role="operator")

        # Start asyncio server in background thread on ephemeral port
        self.loop = asyncio.new_event_loop()
        self.ready = threading.Event()
        self.port = 0

        def _run():
            asyncio.set_event_loop(self.loop)
            async def _start():
                self.srv = await asyncio.start_server(server_mod.handle_client, "127.0.0.1", 0)
                self.port = self.srv.sockets[0].getsockname()[1]
                self.ready.set()
                async with self.srv:
                    await self.srv.serve_forever()
            try:
                self.loop.run_until_complete(_start())
            except asyncio.CancelledError:
                pass

        self.thread = threading.Thread(target=_run, daemon=True)
        self.thread.start()
        self.assertTrue(self.ready.wait(timeout=5))
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        async def _stop():
            self.srv.close()
            await self.srv.wait_closed()
        fut = asyncio.run_coroutine_threadsafe(_stop(), self.loop)
        try:
            fut.result(timeout=3)
        except Exception:
            pass
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=3)
        self.loop.close()

        object.__setattr__(config_mod.config, "db_path", self._orig_db)
        object.__setattr__(config_mod.config, "public_base_url", self._orig_pub)
        object.__setattr__(config_mod.config, "oauth_refresh_grace_seconds", self._orig_grace)
        self.tmpdir.cleanup()

    def test_tool_annotations_classification(self):
        by_name = {t["name"]: t for t in MCP_TOOLS_SPEC}
        for ro in ("hub_read_file", "hub_list_dir", "hub_list_trash", "hub_get_overview", "hub_get_status", "hub_query_audit_logs", "hub_get_audit_event"):
            self.assertTrue(by_name[ro]["annotations"]["readOnlyHint"], ro)
            self.assertFalse(by_name[ro]["annotations"]["destructiveHint"], ro)
        for rw in ("hub_shell", "hub_write_file", "hub_patch_file", "hub_delete_file", "hub_revoke_agent_token"):
            self.assertFalse(by_name[rw]["annotations"]["readOnlyHint"], rw)
            self.assertTrue(by_name[rw]["annotations"]["destructiveHint"], rw)
        self.assertFalse(by_name["hub_restore_file"]["annotations"]["readOnlyHint"])
        self.assertNotIn("hub_send_message", by_name)
        self.assertNotIn("hub_mkdir", by_name)

    def test_401_includes_www_authenticate_and_discovery(self):
        code, headers, _ = _http(f"{self.base}/mcp", method="POST", data=b"{}")
        self.assertEqual(code, 401)
        www = {k.lower(): v for k, v in headers.items()}.get("www-authenticate", "")
        self.assertIn("resource_metadata=\"https://gateway.example.test/.well-known/oauth-protected-resource\"", www)

        c1, _, b1 = _http(f"{self.base}/.well-known/oauth-protected-resource")
        self.assertEqual(c1, 200)
        self.assertEqual(json.loads(b1)["authorization_servers"], ["https://gateway.example.test"])

        c2, _, b2 = _http(f"{self.base}/.well-known/oauth-authorization-server")
        self.assertEqual(c2, 200)
        meta = json.loads(b2)
        self.assertEqual(meta["registration_endpoint"], "https://gateway.example.test/oauth/register")
        self.assertIn("S256", meta["code_challenge_methods_supported"])

    def test_full_oauth_flow_pkce_grace_and_revoke(self):
        # 1. Negative DCR: reject http non-localhost redirect
        c_bad, _, _ = _http(
            f"{self.base}/oauth/register",
            method="POST",
            data=json.dumps({"redirect_uris": ["http://evil.example/cb"]}).encode(),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(c_bad, 400)

        # 2. Valid DCR
        redirect_uri = "https://oauth-redirect.googleusercontent.com/r/test"
        c_reg, _, b_reg = _http(
            f"{self.base}/oauth/register",
            method="POST",
            data=json.dumps({"client_name": "Gemini Web", "redirect_uris": [redirect_uri]}).encode(),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(c_reg, 201)
        client_id = json.loads(b_reg)["client_id"]

        # 3. GET /oauth/authorize -> CSRF nonce
        verifier, challenge = _pkce_pair()
        qs = urllib.parse.urlencode({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "state": "xyz123",
            "scope": "mcp:tools",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        c_get, _, html_body = _http(f"{self.base}/oauth/authorize?{qs}")
        self.assertEqual(c_get, 200)
        m = re.search(r"name='csrf_token' value='([^']+)'", html_body)
        self.assertIsNotNone(m)
        csrf = m.group(1)

        # 4. Negative submit: wrong token
        bad_form = urllib.parse.urlencode({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "state": "xyz123",
            "scope": "mcp:tools",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "csrf_token": csrf,
            "agent_token": "sag_wrong_token",
            "decision": "approve",
        }).encode()
        c_bad_tok, _, html_retry = _http(
            f"{self.base}/oauth/authorize",
            method="POST",
            data=bad_form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(c_bad_tok, 400)
        csrf2 = re.search(r"name='csrf_token' value='([^']+)'", html_retry).group(1)

        # 5. Valid approve -> 302 with code
        ok_form = urllib.parse.urlencode({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "state": "xyz123",
            "scope": "mcp:tools",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "csrf_token": csrf2,
            "agent_token": self.agent_token,
            "decision": "approve",
        }).encode()
        c_ok, h_ok, _ = _http(
            f"{self.base}/oauth/authorize",
            method="POST",
            data=ok_form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(c_ok, 302)
        loc = {k.lower(): v for k, v in h_ok.items()}["location"]
        parsed_loc = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
        self.assertEqual(parsed_loc["state"][0], "xyz123")
        auth_code = parsed_loc["code"][0]

        # 6. Negative token exchange: wrong PKCE verifier
        c_pkce, _, _ = _http(
            f"{self.base}/oauth/token",
            method="POST",
            data=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": auth_code,
                "redirect_uri": redirect_uri,
                "code_verifier": "wrong-verifier",
            }).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(c_pkce, 400)

        # 7. Valid token exchange
        c_tok, _, b_tok = _http(
            f"{self.base}/oauth/token",
            method="POST",
            data=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": auth_code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            }).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(c_tok, 200)
        tok_data = json.loads(b_tok)
        access_token = tok_data["access_token"]
        refresh_token = tok_data["refresh_token"]

        # 8. Replay auth_code must fail
        c_replay, _, _ = _http(
            f"{self.base}/oauth/token",
            method="POST",
            data=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": auth_code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            }).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(c_replay, 400)

        # 9. Call /mcp with OAuth access token -> tools/list succeeds with annotations
        rpc_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode()
        c_mcp, _, b_mcp = _http(
            f"{self.base}/mcp",
            method="POST",
            data=rpc_body,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        self.assertEqual(c_mcp, 200)
        tools_list = json.loads(b_mcp)["result"]["tools"]
        self.assertTrue(any(t["name"] == "hub_read_file" and t["annotations"]["readOnlyHint"] for t in tools_list))

        # 10. Refresh token rotation + 300s concurrent grace window returns identical payload
        ref_form = urllib.parse.urlencode({
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": refresh_token,
        }).encode()
        c_r1, _, b_r1 = _http(f"{self.base}/oauth/token", method="POST", data=ref_form, headers={"Content-Type": "application/x-www-form-urlencoded"})
        c_r2, _, b_r2 = _http(f"{self.base}/oauth/token", method="POST", data=ref_form, headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(c_r1, 200)
        self.assertEqual(c_r2, 200)
        self.assertEqual(json.loads(b_r1), json.loads(b_r2))
        new_access = json.loads(b_r1)["access_token"]

        # 11. Static bearer token still works
        c_static, _, _ = _http(
            f"{self.base}/mcp",
            method="POST",
            data=rpc_body,
            headers={
                "Authorization": f"Bearer {self.agent_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        self.assertEqual(c_static, 200)

        # 12. Revoking the underlying agent invalidates OAuth access tokens immediately
        auth_mod.revoke_agent_token("cloud:gemini-test")
        c_after, _, _ = _http(
            f"{self.base}/mcp",
            method="POST",
            data=rpc_body,
            headers={
                "Authorization": f"Bearer {new_access}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        self.assertEqual(c_after, 401)


if __name__ == "__main__":
    unittest.main()
