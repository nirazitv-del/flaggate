"""Human, JSON, Markdown, and compact LLM-hint formatters for FlagGate verdicts."""

from __future__ import annotations

import json
import os
import sys
from typing import List

from .verifier import CommandVerdict


def _use_color(force_no_color: bool = False) -> bool:
    if force_no_color or os.environ.get("NO_COLOR"):
        return False
    return bool(hasattr(sys.stdout, "isatty") and sys.stdout.isatty())


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if enabled else text


def format_verdicts_text(
    verdicts: List[CommandVerdict],
    no_color: bool = False,
    show_line: bool = False,
    quiet_pass: bool = False,
) -> str:
    color = _use_color(no_color)
    lines: List[str] = []

    if not verdicts:
        return "No runnable commands found."

    fails = sum(1 for v in verdicts if v.status == "fail")
    warns = sum(1 for v in verdicts if v.status == "warn")
    passes = sum(1 for v in verdicts if v.status == "pass")
    unver = sum(1 for v in verdicts if v.status == "unverified")
    total_saved = sum(v.est_tokens_saved for v in verdicts)
    total_ms = sum(v.elapsed_ms for v in verdicts)

    for v in verdicts:
        if quiet_pass and v.status == "pass":
            continue
        prefix = f"L{v.line_no} " if show_line else ""
        if v.status == "pass":
            badge = _paint("PASS", "32;1", color)
        elif v.status == "fail":
            badge = _paint("FAIL", "31;1", color)
        elif v.status == "warn":
            badge = _paint("WARN", "33;1", color)
        else:
            badge = _paint("SKIP", "36;1", color)

        meta = f"{v.elapsed_ms:.0f}ms"
        if v.from_cache:
            meta += ", cached"
        if v.probe_status == "ok":
            meta += f", {v.probe_status}"
        elif v.probe_status != "skipped":
            meta += f", {v.probe_status}"

        lines.append(f"{prefix}[{badge}] {v.command}  " + _paint(f"({meta})", "90", color))
        for iss in v.issues:
            tag = _paint(iss.severity.upper(), "31" if iss.severity == "error" else "33", color)
            lines.append(f"  - [{tag}] {iss.token}: {iss.message}")
            if iss.suggestion:
                lines.append("    " + _paint(f"fix -> {iss.suggestion}", "32", color))
        if v.status == "unverified" and v.note and not v.issues:
            lines.append("    " + _paint(v.note, "90", color))

    summary_parts = [f"{fails} fail", f"{warns} warn", f"{passes} pass"]
    if unver:
        summary_parts.append(f"{unver} skipped")
    summary = f"\nFlagGate: {', '.join(summary_parts)} in {total_ms:.0f}ms (0 LLM tokens used)"
    if total_saved:
        summary += f" | est. ~{total_saved:,} tokens saved vs raw --help"
    lines.append(_paint(summary, "1", color))
    return "\n".join(lines)


def format_verdicts_compact(verdicts: List[CommandVerdict]) -> str:
    return "\n".join(v.compact_hint() for v in verdicts)


def format_verdicts_json(verdicts: List[CommandVerdict]) -> str:
    payload = {
        "tool": "flaggate",
        "llm_tokens_used": 0,
        "summary": {
            "total": len(verdicts),
            "fail": sum(1 for v in verdicts if v.status == "fail"),
            "warn": sum(1 for v in verdicts if v.status == "warn"),
            "pass": sum(1 for v in verdicts if v.status == "pass"),
            "unverified": sum(1 for v in verdicts if v.status == "unverified"),
            "est_tokens_saved_vs_help": sum(v.est_tokens_saved for v in verdicts),
        },
        "results": [v.to_dict() for v in verdicts],
    }
    return json.dumps(payload, indent=2)


def format_verdicts_markdown(verdicts: List[CommandVerdict]) -> str:
    lines = ["### FlagGate Report (0 LLM tokens used)", ""]
    lines.append("| Line | Status | Command | Issues / Fix |")
    lines.append("| ---: | :---: | :--- | :--- |")
    for v in verdicts:
        icon = {"pass": "PASS", "fail": "**FAIL**", "warn": "WARN", "unverified": "SKIP"}[v.status]
        cmd_esc = v.command.replace("|", "\\|")
        if not v.issues:
            detail = v.note or "Verified locally"
        else:
            detail = "; ".join(
                f"`{i.token}`: {i.message}" + (f" (try `{i.suggestion}`)" if i.suggestion else "")
                for i in v.issues
            )
        detail = detail.replace("|", "\\|")
        lines.append(f"| {v.line_no} | {icon} | `{cmd_esc}` | {detail} |")
    return "\n".join(lines)
