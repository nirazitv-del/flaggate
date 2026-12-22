"""PreToolUse hook handler for Claude Code, Cursor, Codex, and generic agent runners.

Reads a JSON hook payload from stdin, verifies the shell command offline in 0 LLM tokens,
and emits either a clean allow (exit 0) or a compact block response with a 1-line fix hint.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, Optional

from .verifier import verify_command


def _extract_command_from_payload(payload: Dict[str, Any]) -> Optional[str]:
    """Support Claude Code, Cursor, Codex, and generic `{command: ...}` hook JSON schemas."""
    # Claude Code PreToolUse: {"tool_name": "Bash", "tool_input": {"command": "..."}}
    tool_input = payload.get("tool_input")
    if isinstance(tool_input, dict):
        for key in ("command", "CommandLine", "cmd", "script"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                return val

    # Direct keys
    for key in ("command", "CommandLine", "cmd", "input"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val

    # Nested arguments
    args = payload.get("arguments")
    if isinstance(args, dict):
        for key in ("command", "CommandLine", "cmd"):
            val = args.get(key)
            if isinstance(val, str) and val.strip():
                return val

    return None


def run_hook(
    stdin_text: str,
    target_os: str = "auto",
    mode: str = "claude",
    use_cache: bool = True,
    probe_any: bool = False,
) -> tuple[int, str]:
    """Process a hook JSON payload and return (exit_code, response_text)."""
    raw = stdin_text.lstrip("\ufeff").strip()
    if not raw:
        return 0, ""

    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return 0, ""
    except json.JSONDecodeError:
        # Fallback: treat raw stdin as a command string
        payload = {"command": raw}

    command = _extract_command_from_payload(payload)
    if not command:
        return 0, ""

    verdicts = verify_command(command, target_os=target_os, use_cache=use_cache, probe_any=probe_any)
    failed = [v for v in verdicts if v.status == "fail"]
    if not failed:
        if mode == "json":
            return 0, json.dumps({"decision": "allow", "verified": len(verdicts)})
        return 0, ""

    hints = " ; ".join(v.compact_hint() for v in failed)
    if mode == "claude":
        # Claude Code PreToolUse convention: exit 0 with hookSpecificOutput deny OR exit 2 with stderr.
        # Returning structured JSON with permissionDecision="deny" feeds the compact hint directly back to the model.
        resp = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": hints,
            }
        }
        return 0, json.dumps(resp)
    if mode == "cursor":
        resp = {"permission": "deny", "agentMessage": hints, "userMessage": hints}
        return 0, json.dumps(resp)
    if mode == "exit2":
        return 2, hints
    return 1, json.dumps({"decision": "deny", "reason": hints, "verdicts": [v.to_dict() for v in failed]})


def run_hook_stdio(target_os: str = "auto", mode: str = "claude", use_cache: bool = True, probe_any: bool = False) -> int:
    data = sys.stdin.read()
    code, out = run_hook(data, target_os=target_os, mode=mode, use_cache=use_cache, probe_any=probe_any)
    if out:
        stream = sys.stderr if code == 2 else sys.stdout
        stream.write(out + "\n")
        stream.flush()
    return code
