"""Extract runnable shell commands from Markdown, LLM responses, and scripts."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import List

SHELL_LANGS = frozenset(
    {
        "bash",
        "sh",
        "zsh",
        "shell",
        "console",
        "terminal",
        "powershell",
        "ps1",
        "ps",
        "pwsh",
        "cmd",
        "bat",
        "batch",
        "dos",
    }
)

_FENCE_OPEN_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*([A-Za-z0-9_+-]*)[ \t]*$")
_INLINE_PROMPT_RE = re.compile(r"^[ \t]*(?:PS\s+[A-Za-z]:\\[^>]*>|PS>|\$)\s+(.+)$")
_CMD_HEAD_RE = re.compile(
    r"^(?:sudo\s+|env\s+|curl(?:\.exe)?|wget|git|gh|docker|kubectl|helm|tar(?:\.exe)?|ssh|scp|rsync|npm|npx|pnpm|yarn|pip3?|python3?|py|node|cargo|go|ffmpeg|rg|grep|sed|awk|rm|ls|cp|mv|mkdir|touch|export|head|tail|cat|date|xargs|readlink|findstr|robocopy|winget|certutil|netstat|ipconfig)\b",
    re.IGNORECASE,
)


@dataclass
class ExtractedCommand:
    command: str
    line_no: int
    lang: str = ""


def _join_block_continuations(lines: List[tuple[int, str]]) -> List[tuple[int, str]]:
    """Join multi-line commands ending in `\\` or PowerShell backtick `` ` ``."""
    out: List[tuple[int, str]] = []
    buf: List[str] = []
    start_line = 0
    for ln, raw in lines:
        stripped = raw.rstrip()
        if not buf:
            start_line = ln
        if stripped.endswith("\\") and not stripped.endswith("\\\\"):
            buf.append(stripped[:-1].rstrip())
            continue
        if stripped.endswith("`"):
            buf.append(stripped[:-1].rstrip())
            continue
        buf.append(stripped)
        out.append((start_line, " ".join(part.strip() for part in buf if part.strip())))
        buf = []
    if buf:
        out.append((start_line, " ".join(part.strip() for part in buf if part.strip())))
    return out


def extract_shell_commands(text: str) -> List[ExtractedCommand]:
    """Extract shell commands from Markdown fenced blocks (or plain shell text if no fences)."""
    raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    has_fences = any(_FENCE_OPEN_RE.match(ln) for ln in raw_lines)
    results: List[ExtractedCommand] = []

    if not has_fences:
        # Treat input as raw shell script / command list
        indexed = [(i + 1, ln) for i, ln in enumerate(raw_lines)]
        for ln, cmd in _join_block_continuations(indexed):
            st = cmd.strip()
            if not st or st.startswith("#"):
                continue
            results.append(ExtractedCommand(command=st, line_no=ln, lang="raw"))
        return results

    in_fence = False
    fence_marker = ""
    fence_lang = ""
    block_lines: List[tuple[int, str]] = []

    def flush_block() -> None:
        if not block_lines:
            return
        is_shell = fence_lang in SHELL_LANGS
        is_unlabeled = fence_lang == ""
        if not (is_shell or is_unlabeled):
            return
        joined = _join_block_continuations(block_lines)
        has_prompts = any(_INLINE_PROMPT_RE.match(line) for _, line in joined)
        for ln, line in joined:
            st = line.strip()
            if not st or st.startswith("#"):
                continue
            # In `console` / prompt-style blocks, skip sample output lines that don't start with a prompt
            if fence_lang == "console" or has_prompts:
                mp = _INLINE_PROMPT_RE.match(line)
                if mp:
                    results.append(ExtractedCommand(command=mp.group(1).strip(), line_no=ln, lang=fence_lang))
                continue
            if is_unlabeled:
                # Only extract unlabeled fence lines that clearly start with a known CLI
                if _CMD_HEAD_RE.match(st):
                    results.append(ExtractedCommand(command=st, line_no=ln, lang="auto"))
                continue
            results.append(ExtractedCommand(command=st, line_no=ln, lang=fence_lang))

    for idx, line in enumerate(raw_lines, start=1):
        mf = _FENCE_OPEN_RE.match(line)
        if not in_fence:
            if mf:
                in_fence = True
                fence_marker = mf.group(1)[0] * len(mf.group(1))
                fence_lang = mf.group(2).lower()
                block_lines = []
            continue
        if mf and mf.group(1).startswith(fence_marker[0]) and len(mf.group(1)) >= len(fence_marker) and not mf.group(2):
            flush_block()
            in_fence = False
            fence_marker = ""
            fence_lang = ""
            block_lines = []
            continue
        block_lines.append((idx, line))

    if in_fence:
        flush_block()

    return results
