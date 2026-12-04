"""MCP tool specifications for server-agents-gateway v2.2."""

MCP_TOOLS_SPEC = [
    {
        "name": "hub_shell",
        "description": (
            "Run a command via bash -lc as root on the host (audited, no sandbox). "
            "Top-level `rm` goes to the 30-day recycle bin; child processes and /bin/rm delete for real. "
            "Output is capped at 50 KiB by default (`truncated: true` when clipped). "
            "Redirect output for background commands (`nohup cmd </dev/null >/tmp/x.log 2>&1 &`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Passed to bash -lc"},
                "reason": {"type": "string", "description": "Why this command is being run"},
                "cwd": {"type": "string", "description": "Working directory"},
                "timeout_seconds": {"type": "integer", "description": "Timeout in seconds, default 120, max 3600"},
            },
            "required": ["command", "reason"],
        },
    },
    {
        "name": "hub_read_file",
        "description": (
            "Read a UTF-8 text file (rejects directories, binaries, pipes, devices). "
            "Capped at 50 KiB or 2000 lines by default; when `truncated` is true, continue with `offset=next_offset`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "offset": {"type": "integer", "description": "1-based start line", "default": 1},
                "limit": {"type": "integer", "description": "Max lines to return (default 2000)"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "hub_list_dir",
        "description": (
            "List a directory (non-recursive). Returns name, is_dir, is_symlink, size, mtime. "
            "Defaults to 200 entries (max 2000); supports optional prefix and glob filters."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "limit": {"type": "integer", "description": "Max entries to return (default 200, max 2000)", "default": 200},
                "prefix": {"type": "string", "description": "Optional filename prefix filter"},
                "glob": {"type": "string", "description": "Optional fnmatch glob filter (e.g. `*.py`)"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "hub_write_file",
        "description": (
            "Create or overwrite a UTF-8 text file (auto-creates parent dirs). "
            "Backs up existing content to the recycle bin and rewrites in place (preserving inode, owner, mode)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["path", "content", "reason"],
        },
    },
    {
        "name": "hub_patch_file",
        "description": (
            "Edit a UTF-8 text file in place (previous content goes to the recycle bin). "
            "Pass `edits` for one or more non-overlapping unique replacements matched against the original file, "
            "or `old_string` + `new_string` (with optional `replace_all`) for a single replacement."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "edits": {
                    "type": "array",
                    "description": "Batch of non-overlapping targeted replacements matched against the original file",
                    "items": {
                        "type": "object",
                        "properties": {
                            "old_string": {"type": "string"},
                            "new_string": {"type": "string"},
                        },
                        "required": ["old_string", "new_string"],
                    },
                },
                "old_string": {"type": "string", "description": "Single-edit exact text to replace"},
                "new_string": {"type": "string", "description": "Single-edit replacement text"},
                "replace_all": {"type": "boolean", "default": False},
                "reason": {"type": "string"},
            },
            "required": ["path", "reason"],
        },
    },
    {
        "name": "hub_delete_file",
        "description": (
            "Move files or directories to the 30-day recycle bin (symlinks moved as links). "
            "Pass `path` for one or `paths` for several."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "paths": {"type": "array", "items": {"type": "string"}},
                "reason": {"type": "string"},
            },
            "required": ["reason"],
        },
    },
    {
        "name": "hub_list_trash",
        "description": "List recycle-bin entries (metadata only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prefix": {"type": "string", "description": "Filter original_path prefix"},
                "limit": {"type": "integer", "default": 50},
            },
        },
    },
    {
        "name": "hub_restore_file",
        "description": (
            "Restore a recycle-bin item by trash_id. Set overwrite=true to displace an existing file "
            "(also moves the displaced file to the recycle bin as displaced_trash_id)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "trash_id": {"type": "string"},
                "reason": {"type": "string"},
                "overwrite": {"type": "boolean", "default": False},
            },
            "required": ["trash_id", "reason"],
        },
    },
    {
        "name": "hub_get_overview",
        "description": (
            "Read SERVER_AGENTS.md from disk (no cache). Call once at session start; before touching a service, "
            "read its section via `section`. When adding, removing, or moving a service, update its ### section "
            "under ## Inventory (including `- probe:`) in the same turn. Do not edit the generated sag-status fence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "section": {
                    "type": "string",
                    "description": (
                        "Optional. Omit for default digest (Inventory as index). `all` = whole file. "
                        "`toc` = status table + headings. Otherwise comma-separated ## / ### titles."
                    ),
                },
            },
        },
    },
    {
        "name": "hub_rebuild_overview",
        "description": "Refresh the generated status fence in SERVER_AGENTS.md without rewriting Inventory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "reason": {"type": "string", "default": "refresh status"},
            },
        },
    },
    {
        "name": "hub_query_audit_logs",
        "description": (
            "List compacted audit events (no stdout/stderr bodies). Use hub_get_audit_event for full details."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "since": {"type": "string"},
                "until": {"type": "string"},
                "agent_id": {"type": "string"},
                "target": {"type": "string"},
                "action_type": {"type": "string"},
                "tool_name": {"type": "string"},
                "status": {"type": "string", "enum": ["SUCCESS", "FAILED", "REJECTED", "ERROR"]},
                "keyword": {"type": "string"},
                "limit": {"type": "integer", "default": 20},
                "offset": {"type": "integer", "default": 0},
            },
        },
    },
    {
        "name": "hub_get_audit_event",
        "description": "Fetch one audit event including stdout/stderr/diff.",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
        },
    },
    {
        "name": "hub_get_status",
        "description": (
            "Host snapshot: load, memory, disks, failed units, docker counts, and probe summary "
            "(lists down probes by default; pass verbose=true for all probes)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "verbose": {"type": "boolean", "default": False, "description": "Include all probes instead of summary + down only"},
            },
        },
    },
    {
        "name": "hub_issue_agent_token",
        "description": "[Admin only] Issue an operator bearer token for a new agent.",
        "inputSchema": {
            "type": "object",
            "properties": {"agent_id": {"type": "string"}},
            "required": ["agent_id"],
        },
    },
    {
        "name": "hub_revoke_agent_token",
        "description": "[Admin only] Revoke an agent's token.",
        "inputSchema": {
            "type": "object",
            "properties": {"agent_id": {"type": "string"}},
            "required": ["agent_id"],
        },
    },
]

ADMIN_ONLY_TOOL_NAMES = {"hub_issue_agent_token", "hub_revoke_agent_token"}

_READ_ONLY_TOOLS = {
    "hub_read_file",
    "hub_list_dir",
    "hub_list_trash",
    "hub_get_overview",
    "hub_query_audit_logs",
    "hub_get_audit_event",
    "hub_get_status",
}

_DESTRUCTIVE_TOOLS = {
    "hub_shell",
    "hub_write_file",
    "hub_patch_file",
    "hub_delete_file",
    "hub_revoke_agent_token",
}

for _tool in MCP_TOOLS_SPEC:
    _name = _tool["name"]
    if _name in _READ_ONLY_TOOLS:
        _tool["annotations"] = {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        }
    elif _name in _DESTRUCTIVE_TOOLS:
        _tool["annotations"] = {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": _name == "hub_shell",
        }
    else:
        _tool["annotations"] = {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        }
