"""Zero-dependency JSON-RPC 2.0 stdio MCP server for FlagGate.

Exposes three ultra-compact tools so any MCP-capable agent (Claude Code, Cursor,
Codex, Zed, VS Code, etc.) can verify CLI flags in ~30 tokens instead of dumping
2,000-5,000 tokens of raw `--help` output into context.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional

from .help_probe import probe_binary_help
from .parser import normalize_binary
from .verifier import verify_command, verify_markdown

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "flaggate", "version": "0.1.0"}

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "verify_command",
        "description": (
            "Verify a shell command's CLI flags, subcommands, and OS dialect locally "
            "using 0 LLM tokens before executing it. Returns a tiny pass/fail verdict "
            "with exact fix hints instead of dumping full `--help` output."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Shell command string to verify."},
                "target_os": {
                    "type": "string",
                    "enum": ["auto", "windows-ps", "windows-cmd", "macos", "linux"],
                    "description": "Target shell/OS dialect (default: auto).",
                },
            },
            "required": ["command"],
        },
    },
    {
        "name": "get_valid_flags",
        "description": (
            "Look up ONLY matching valid flags for a local CLI binary/subcommand "
            "(saves 90-98% tokens compared to running `<cmd> --help`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary": {"type": "string", "description": "CLI binary name, e.g. git, docker, curl."},
                "subcommand": {"type": "string", "description": "Optional subcommand, e.g. clone, run."},
                "query": {"type": "string", "description": "Optional keyword filter, e.g. depth, port, format."},
                "limit": {"type": "integer", "description": "Max flags to return (default 15, max 40)."},
            },
            "required": ["binary"],
        },
    },
    {
        "name": "scan_markdown",
        "description": "Scan a Markdown snippet or LLM response for shell commands with hallucinated flags.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Markdown or shell text to scan."},
                "target_os": {
                    "type": "string",
                    "enum": ["auto", "windows-ps", "windows-cmd", "macos", "linux"],
                },
            },
            "required": ["text"],
        },
    },
]


def _call_verify_command(args: Dict[str, Any]) -> Dict[str, Any]:
    command = str(args.get("command", "")).strip()
    target_os = str(args.get("target_os", "auto"))
    if not command:
        return {"isError": True, "content": [{"type": "text", "text": "Missing required `command`."}]}
    verdicts = verify_command(command, target_os=target_os)
    has_fail = any(v.status == "fail" for v in verdicts)
    lines = [v.compact_hint() for v in verdicts]
    saved = sum(v.est_tokens_saved for v in verdicts)
    summary = "\n".join(lines) if lines else "No runnable command detected."
    if saved:
        summary += f"\n(est. ~{saved} tokens saved vs full --help)"
    return {
        "isError": has_fail,
        "content": [{"type": "text", "text": summary}],
    }


def _call_get_valid_flags(args: Dict[str, Any]) -> Dict[str, Any]:
    binary = str(args.get("binary", "")).strip()
    subcommand = str(args.get("subcommand", "")).strip()
    query = str(args.get("query", "")).strip().lower()
    limit = min(40, max(1, int(args.get("limit", 15))))
    if not binary:
        return {"isError": True, "content": [{"type": "text", "text": "Missing required `binary`."}]}

    b_norm = normalize_binary(binary)
    subs = subcommand.split() if subcommand else []
    probe = probe_binary_help(binary, b_norm, subcmds=subs)
    if probe.status != "ok" or probe.spec is None:
        return {
            "isError": True,
            "content": [{"type": "text", "text": probe.message or f"Could not inspect `{binary}`."}],
        }

    spec = probe.spec
    items = sorted(spec.flag_info.values(), key=lambda fi: fi.flag)
    if query:
        items = [
            fi
            for fi in items
            if query in fi.flag.lower() or query in fi.description.lower()
        ]
    shown = items[:limit]
    if not shown:
        return {
            "content": [
                {
                    "type": "text",
                    "text": f"No flags matching `{query}` found for `{b_norm}` ({len(spec.flags)} total flags).",
                }
            ]
        }

    full_est = max(1, round(spec.raw_char_count / 4))
    lines = [
        f"{fi.flag}{' <val>' if fi.takes_value else ''}" + (f": {fi.description}" if fi.description else "")
        for fi in shown
    ]
    body = "\n".join(lines)
    compact_est = max(1, round(len(body) / 4))
    saved = max(0, full_est - compact_est)
    header = f"Valid flags for `{b_norm}{' ' + ' '.join(subs) if subs else ''}` ({len(shown)}/{len(items)} matches, ~{saved} tokens saved vs full --help):"
    return {"content": [{"type": "text", "text": header + "\n" + body}]}


def _call_scan_markdown(args: Dict[str, Any]) -> Dict[str, Any]:
    text = str(args.get("text", ""))
    target_os = str(args.get("target_os", "auto"))
    verdicts = verify_markdown(text, target_os=target_os)
    flagged = [v for v in verdicts if v.issues]
    if not flagged:
        return {"content": [{"type": "text", "text": f"OK: {len(verdicts)} command(s) scanned, 0 issues found."}]}
    lines = [f"L{v.line_no}: {v.compact_hint()}" for v in flagged]
    return {"isError": True, "content": [{"type": "text", "text": "\n".join(lines)}]}


def handle_rpc_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Handle one JSON-RPC 2.0 request/notification. Returns None for notifications."""
    method = msg.get("method", "")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "notifications/initialized" or msg_id is None:
        return None

    if method == "initialize":
        client_proto = params.get("protocolVersion") if isinstance(params, dict) else None
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": client_proto or PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name", "") if isinstance(params, dict) else ""
        targs = params.get("arguments", {}) if isinstance(params, dict) else {}
        if not isinstance(targs, dict):
            targs = {}
        if name == "verify_command":
            result = _call_verify_command(targs)
        elif name == "get_valid_flags":
            result = _call_get_valid_flags(targs)
        elif name == "scan_markdown":
            result = _call_scan_markdown(targs)
        else:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            }
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    """Run newline-delimited JSON-RPC 2.0 MCP server on stdin/stdout."""
    for line in sys.stdin:
        raw = line.lstrip("\ufeff").strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(msg, dict):
            continue
        resp = handle_rpc_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0
