"""Command-line interface for FlagGate."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .formatters import (
    format_verdicts_compact,
    format_verdicts_json,
    format_verdicts_markdown,
    format_verdicts_text,
)
from .help_probe import clear_cache, probe_binary_help
from .hook import run_hook_stdio
from .mcp_server import serve_stdio
from .parser import normalize_binary
from .verifier import verify_command, verify_markdown


def _emit(verdicts, fmt: str, no_color: bool, show_line: bool = False, quiet_pass: bool = False) -> int:
    if fmt == "json":
        print(format_verdicts_json(verdicts))
    elif fmt == "compact":
        print(format_verdicts_compact(verdicts))
    elif fmt == "markdown":
        print(format_verdicts_markdown(verdicts))
    else:
        print(format_verdicts_text(verdicts, no_color=no_color, show_line=show_line, quiet_pass=quiet_pass))
    return 1 if any(v.status == "fail" for v in verdicts) else 0


def _cmd_check(args: argparse.Namespace) -> int:
    command = " ".join(args.command).strip()
    if not command:
        print("Error: pass a command string to verify.", file=sys.stderr)
        return 2
    verdicts = verify_command(
        command,
        target_os=args.target,
        use_cache=not args.no_cache,
        probe_any=args.probe_any,
    )
    return _emit(verdicts, args.format, args.no_color, quiet_pass=args.quiet_pass)


def _cmd_pipe(args: argparse.Namespace) -> int:
    if args.file:
        with open(args.file, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    else:
        text = sys.stdin.read().lstrip("\ufeff")
    verdicts = verify_markdown(
        text,
        target_os=args.target,
        use_cache=not args.no_cache,
        probe_any=args.probe_any,
    )
    return _emit(verdicts, args.format, args.no_color, show_line=True, quiet_pass=args.quiet_pass)


def _cmd_flags(args: argparse.Namespace) -> int:
    b_norm = normalize_binary(args.binary)
    subs = args.subcommand.split() if args.subcommand else []
    probe = probe_binary_help(
        args.binary,
        b_norm,
        subcmds=subs,
        use_cache=not args.no_cache,
        probe_any=args.probe_any,
    )
    if probe.status != "ok" or probe.spec is None:
        print(f"FlagGate: {probe.message or 'Unable to probe binary.'}", file=sys.stderr)
        return 1
    spec = probe.spec
    query = (args.query or "").lower().strip()
    items = sorted(spec.flag_info.values(), key=lambda fi: fi.flag)
    if query:
        items = [fi for fi in items if query in fi.flag.lower() or query in fi.description.lower()]
    shown = items[: args.limit]
    lines = [
        f"{fi.flag}{' <val>' if fi.takes_value else ''}" + (f"  — {fi.description}" if fi.description else "")
        for fi in shown
    ]
    body = "\n".join(lines)
    full_est = max(1, round(spec.raw_char_count / 4))
    compact_est = max(1, round(len(body) / 4)) if body else 0
    saved = max(0, full_est - compact_est)
    if lines:
        print(body)
    else:
        print(f"(no flags matched `{query}`)")
    print(f"\n[{len(shown)}/{len(items)} flags shown | est. ~{saved:,} tokens saved vs raw --help (~{full_est:,} tok)]")
    return 0


def _cmd_hook(args: argparse.Namespace) -> int:
    return run_hook_stdio(
        target_os=args.target,
        mode=args.mode,
        use_cache=not args.no_cache,
        probe_any=args.probe_any,
    )


def _cmd_cache(args: argparse.Namespace) -> int:
    if args.action == "clear":
        removed = clear_cache()
        print(f"Cleared {removed} cached help spec(s).")
        return 0
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    samples = [
        "git clone --shallow https://github.com/user/repo.git",
        "git log --compact -n 5",
        "docker run --auto-remove --port 8080:80 nginx",
        "curl -sSL https://example.com",
        "tar --extract-all archive.tar.gz",
        "ssh --port 2222 user@host",
        "git status -s",
    ]
    print("=== FlagGate Offline Demo (0 LLM tokens used) ===\n")
    verdicts = []
    for cmd in samples:
        verdicts.extend(
            verify_command(cmd, target_os=args.target, use_cache=not args.no_cache, probe_any=False)
        )
    print(format_verdicts_text(verdicts, no_color=args.no_color))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flaggate",
        description="Zero-dependency offline verifier for LLM-hallucinated CLI flags, subcommands, and OS shell dialects.",
    )
    parser.add_argument("--version", action="version", version=f"flaggate {__version__}")

    sub = parser.add_subparsers(dest="subcommand")

    # check
    p_check = sub.add_parser("check", help="Verify a single shell command (or chained commands).")
    p_check.add_argument("command", nargs=argparse.REMAINDER, help="Shell command string to verify.")
    p_check.add_argument("--target", choices=["auto", "windows-ps", "windows-cmd", "macos", "linux"], default="auto")
    p_check.add_argument("--format", choices=["text", "compact", "json", "markdown"], default="text")
    p_check.add_argument("--no-color", action="store_true")
    p_check.add_argument("--no-cache", action="store_true")
    p_check.add_argument("--probe-any", action="store_true", help="Allow probing binaries outside the safe allowlist.")
    p_check.add_argument("--quiet-pass", action="store_true", help="Only print failing/warning/skipped commands.")
    p_check.set_defaults(func=_cmd_check)

    # pipe
    p_pipe = sub.add_parser("pipe", help="Scan Markdown, LLM output, or a shell script (stdin or file).")
    p_pipe.add_argument("file", nargs="?", help="Optional file path to scan (defaults to stdin).")
    p_pipe.add_argument("--target", choices=["auto", "windows-ps", "windows-cmd", "macos", "linux"], default="auto")
    p_pipe.add_argument("--format", choices=["text", "compact", "json", "markdown"], default="text")
    p_pipe.add_argument("--no-color", action="store_true")
    p_pipe.add_argument("--no-cache", action="store_true")
    p_pipe.add_argument("--probe-any", action="store_true")
    p_pipe.add_argument("--quiet-pass", action="store_true")
    p_pipe.set_defaults(func=_cmd_pipe)

    # flags
    p_flags = sub.add_parser("flags", help="Return only matching valid flags (tiny token footprint vs raw --help).")
    p_flags.add_argument("binary", help="CLI binary name (e.g. git, curl, tar, docker).")
    p_flags.add_argument("subcommand", nargs="?", default="", help="Optional subcommand (e.g. clone, run).")
    p_flags.add_argument("-q", "--query", default="", help="Keyword filter (e.g. depth, output, proxy).")
    p_flags.add_argument("-n", "--limit", type=int, default=15)
    p_flags.add_argument("--no-cache", action="store_true")
    p_flags.add_argument("--probe-any", action="store_true")
    p_flags.set_defaults(func=_cmd_flags)

    # hook
    p_hook = sub.add_parser("hook", help="PreToolUse hook handler (reads JSON from stdin).")
    p_hook.add_argument("--mode", choices=["claude", "cursor", "exit2", "json"], default="claude")
    p_hook.add_argument("--target", choices=["auto", "windows-ps", "windows-cmd", "macos", "linux"], default="auto")
    p_hook.add_argument("--no-cache", action="store_true")
    p_hook.add_argument("--probe-any", action="store_true")
    p_hook.set_defaults(func=_cmd_hook)

    # mcp
    p_mcp = sub.add_parser("mcp", help="Run zero-dependency JSON-RPC 2.0 stdio MCP server.")
    p_mcp.set_defaults(func=lambda _a: serve_stdio())

    # cache
    p_cache = sub.add_parser("cache", help="Manage cached local help specs.")
    p_cache.add_argument("action", choices=["clear"])
    p_cache.set_defaults(func=_cmd_cache)

    # demo
    p_demo = sub.add_parser("demo", help="Run built-in demo against common LLM-hallucinated commands.")
    p_demo.add_argument("--target", choices=["auto", "windows-ps", "windows-cmd", "macos", "linux"], default="auto")
    p_demo.add_argument("--no-color", action="store_true")
    p_demo.add_argument("--no-cache", action="store_true")
    p_demo.set_defaults(func=_cmd_demo)

    # version
    p_ver = sub.add_parser("version", help="Print FlagGate version.")
    p_ver.set_defaults(func=lambda _a: (print(f"flaggate {__version__}"), 0)[1])

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    return int(args.func(args))
