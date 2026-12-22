"""Quote-aware shell command splitter and tokenizer for FlagGate.

Designed to safely parse Bash, Zsh, sh, cmd.exe, and PowerShell command strings
without executing them. Handles Windows paths, bundled short flags, `--flag=val`,
`--` option terminators, wrappers (`sudo`, `env`, `time`), and inline chains.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
import re
from typing import List, Optional, Tuple

WRAPPERS = frozenset({"sudo", "env", "command", "nohup", "time", "exec", "winpty", "nice", "doas"})

# Wrapper flags that consume the immediately following token
WRAPPER_VALUE_FLAGS = {
    "sudo": frozenset({"-u", "--user", "-g", "--group", "-C", "--close-from", "-h", "--host", "-p", "--prompt", "-r", "--role", "-t", "--type"}),
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "time": frozenset({"-f", "--format", "-o", "--output"}),
    "doas": frozenset({"-u", "-C"}),
}

WINDOWS_SLASH_BINARIES = frozenset(
    {
        "robocopy",
        "findstr",
        "netstat",
        "ipconfig",
        "certutil",
        "xcopy",
        "tasklist",
        "taskkill",
        "icacls",
        "sc",
        "schtasks",
        "netsh",
        "reg",
        "wmic",
        "dir",
        "copy",
        "move",
        "attrib",
        "sfc",
        "dism",
        "bcdedit",
        "where",
        "chkdsk",
    }
)

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_NEGATIVE_NUM_RE = re.compile(r"^-\d+(\.\d+)?$")
_PROMPT_RE = re.compile(r"^(?:PS\s+[A-Za-z]:\\[^>]*>|PS>|C:\\[^>]*>|\$|>|#)\s+")
_WIN_SLASH_FLAG_RE = re.compile(r"^/[A-Za-z?][A-Za-z0-9_-]*(?::.*)?$")
_CHAIN_OP_RE = re.compile(r"(&&|\|\||[;|\n])")


@dataclass
class FlagToken:
    raw: str
    name: str
    value: Optional[str]
    kind: str  # "long" | "short" | "single_long" | "slash"
    token_index: int
    is_bundled: bool = False
    bundle_parent: Optional[str] = None


@dataclass
class ParsedCommand:
    raw: str
    tokens: List[str] = field(default_factory=list)
    binary: str = ""
    binary_norm: str = ""
    env_vars: List[str] = field(default_factory=list)
    wrappers: List[str] = field(default_factory=list)
    arg_start_index: int = 1
    chain_ops: List[str] = field(default_factory=list)
    line_no: int = 1
    module_mode: Optional[str] = None  # e.g. "pip" for `python -m pip install ...`
    git_global_skip: int = 0


def normalize_binary(name: str) -> str:
    """Normalize a binary token to its lowercase stem (keeps .exe stripped)."""
    if not name:
        return ""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    lower = base.lower()
    for ext in (".exe", ".cmd", ".bat", ".com"):
        if lower.endswith(ext) and len(lower) > len(ext):
            return lower[: -len(ext)]
    return lower


def strip_prompt_prefix(line: str) -> str:
    """Remove leading shell prompt prefixes like `$ `, `PS> `, `PS C:\\...> `."""
    return _PROMPT_RE.sub("", line.lstrip())


def join_continuations(text: str) -> str:
    """Join bash trailing-backslash and PowerShell trailing-backtick continuations."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"\\\n[ \t]*", " ", text)
    text = re.sub(r"`\n[ \t]*", " ", text)
    return text


def split_commands(text: str, strip_prompts: bool = False) -> List[Tuple[str, List[str], int]]:
    """Split a multi-line or chained shell string into (segment, chain_ops_seen, line_no)."""
    joined = join_continuations(text)
    segments: List[Tuple[str, List[str], int]] = []
    buf: List[str] = []
    quote: Optional[str] = None
    line_no = 1
    seg_start_line = 1
    chain_ops_all: List[str] = []

    i = 0
    n = len(joined)
    while i < n:
        ch = joined[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n and joined[i + 1] in ('"', "\\", "$", "`"):
                buf.append(joined[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            if ch == "\n":
                line_no += 1
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue

        if ch == "#" and (not buf or buf[-1].isspace()):
            while i < n and joined[i] != "\n":
                i += 1
            continue

        if ch == "\\" and i + 1 < n and joined[i + 1] in ("'", '"', " ", ";", "|", "&"):
            buf.append(ch)
            buf.append(joined[i + 1])
            i += 2
            continue

        two = joined[i : i + 2]
        if two in ("&&", "||"):
            seg = "".join(buf).strip()
            if seg:
                segments.append((seg, [two], seg_start_line))
            chain_ops_all.append(two)
            buf = []
            i += 2
            seg_start_line = line_no
            continue

        if ch in (";", "|", "\n"):
            seg = "".join(buf).strip()
            if seg:
                segments.append((seg, [], seg_start_line))
            buf = []
            if ch == "\n":
                line_no += 1
            seg_start_line = line_no
            i += 1
            continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        segments.append((tail, [], seg_start_line))

    if strip_prompts:
        cleaned: List[Tuple[str, List[str], int]] = []
        for seg, ops, ln in segments:
            seg = strip_prompt_prefix(seg).strip()
            if seg and not seg.startswith("#"):
                cleaned.append((seg, ops, ln))
        return cleaned
    return [(s, ops, ln) for s, ops, ln in segments if s and not s.startswith("#")]


def tokenize(segment: str) -> List[str]:
    """Tokenize a single shell command segment safely without breaking Windows paths."""
    tokens: List[str] = []
    cur: List[str] = []
    quote: Optional[str] = None
    in_token = False

    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < n and segment[i + 1] in ('"', "\\", "$", "`"):
                cur.append(segment[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
                i += 1
                continue
            cur.append(ch)
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            in_token = True
            i += 1
            continue

        if ch == "\\" and i + 1 < n and segment[i + 1] in (" ", "\t", "'", '"'):
            cur.append(segment[i + 1])
            in_token = True
            i += 2
            continue

        if ch.isspace():
            if in_token:
                tokens.append("".join(cur))
                cur = []
                in_token = False
            i += 1
            continue

        # Stop before shell redirections like `2>&1`, `>/dev/null`, `>>file`
        if ch in (">", "<") and not in_token:
            break
        if ch == "2" and i + 1 < n and segment[i + 1] == ">" and not in_token:
            break

        cur.append(ch)
        in_token = True
        i += 1

    if in_token:
        tokens.append("".join(cur))
    return tokens


def parse_command_segment(segment: str, chain_ops: Optional[List[str]] = None, line_no: int = 1) -> Optional[ParsedCommand]:
    """Parse one shell command segment into binary, wrappers, env vars, and args."""
    tokens = tokenize(segment)
    if not tokens:
        return None

    env_vars: List[str] = []
    wrappers: List[str] = []
    idx = 0
    n = len(tokens)

    while idx < n:
        tok = tokens[idx]
        if _ENV_ASSIGN_RE.match(tok):
            env_vars.append(tok)
            idx += 1
            continue

        norm = normalize_binary(tok)
        if norm in WRAPPERS:
            wrappers.append(norm)
            idx += 1
            vflags = WRAPPER_VALUE_FLAGS.get(norm, frozenset())
            while idx < n and tokens[idx].startswith("-") and tokens[idx] != "--":
                ftok = tokens[idx]
                idx += 1
                if "=" not in ftok and ftok in vflags and idx < n:
                    idx += 1
            if idx < n and tokens[idx] == "--":
                idx += 1
            continue

        break

    if idx >= n:
        return None

    binary = tokens[idx]
    binary_norm = normalize_binary(binary)
    # Strip trailing redirect tokens (`> out.txt`, `2>&1`, etc.)
    clean_tokens = tokens[idx:]
    final_tokens: List[str] = []
    j = 0
    while j < len(clean_tokens):
        ct = clean_tokens[j]
        if ct in (">", ">>", "<", "2>", "2>>", "&>", "1>", "2>&1") or (
            re.match(r"^(?:\d?>>?|\d?<|&>)", ct) and len(ct) <= 4
        ):
            break
        final_tokens.append(ct)
        j += 1

    cmd = ParsedCommand(
        raw=segment,
        tokens=final_tokens,
        binary=binary,
        binary_norm=binary_norm,
        env_vars=env_vars,
        wrappers=wrappers,
        arg_start_index=1,
        chain_ops=list(chain_ops or []),
        line_no=line_no,
    )

    # Detect `python -m <module> ...`
    if binary_norm in ("python", "python3", "py"):
        k = 1
        while k < len(final_tokens):
            t = final_tokens[k]
            if t == "-m" and k + 1 < len(final_tokens):
                cmd.module_mode = final_tokens[k + 1]
                cmd.arg_start_index = k + 2
                break
            if t.startswith("-m") and len(t) > 2:
                cmd.module_mode = t[2:]
                cmd.arg_start_index = k + 1
                break
            if not t.startswith("-"):
                break
            k += 1

    return cmd


def parse_commands(text: str, strip_prompts: bool = False) -> List[ParsedCommand]:
    """Split and parse one or more shell commands from text."""
    results: List[ParsedCommand] = []
    for seg, ops, ln in split_commands(text, strip_prompts=strip_prompts):
        parsed = parse_command_segment(seg, chain_ops=ops, line_no=ln)
        if parsed is not None:
            results.append(parsed)
    return results


def is_flag_token(token: str, binary_norm: str = "") -> bool:
    """Return True if token looks like a CLI flag rather than a value/path/number."""
    if not token or token == "-" or token == "--":
        return False
    if _NEGATIVE_NUM_RE.match(token):
        return False
    if token.startswith("--") and len(token) > 2:
        name = token.split("=", 1)[0]
        return bool(re.match(r"^--[A-Za-z0-9][A-Za-z0-9_.-]*$", name))
    if token.startswith("-") and len(token) >= 2:
        if token[1].isalpha() or token[1] in ("?", "#"):
            return True
    if binary_norm in WINDOWS_SLASH_BINARIES and _WIN_SLASH_FLAG_RE.match(token):
        return True
    return False


def extract_flag_tokens(
    args: List[str],
    binary_norm: str = "",
    allow_single_dash_long: bool = False,
) -> List[FlagToken]:
    """Extract candidate flag tokens from args, stopping cleanly at `--`."""
    found: List[FlagToken] = []
    for idx, tok in enumerate(args):
        if tok == "--":
            break
        if not is_flag_token(tok, binary_norm=binary_norm):
            continue

        if tok.startswith("--"):
            if "=" in tok:
                name, val = tok.split("=", 1)
            else:
                name, val = tok, None
            found.append(FlagToken(raw=tok, name=name, value=val, kind="long", token_index=idx))
            continue

        if binary_norm in WINDOWS_SLASH_BINARIES and tok.startswith("/"):
            if ":" in tok:
                name, val = tok.split(":", 1)
            else:
                name, val = tok, None
            found.append(FlagToken(raw=tok, name=name.upper(), value=val, kind="slash", token_index=idx))
            continue

        if tok.startswith("-") and len(tok) > 2:
            if allow_single_dash_long:
                if "=" in tok:
                    name, val = tok.split("=", 1)
                else:
                    name, val = tok, None
                found.append(FlagToken(raw=tok, name=name, value=val, kind="single_long", token_index=idx))
                continue
            # Also capture exact token for tools whose `--help` uses single-dash long flags
            # Verifier handles deciding single-dash-long vs bundled short flags (`-sSL`, `-rf`, `-mmsg`).
            found.append(
                FlagToken(
                    raw=tok,
                    name=tok,
                    value=None,
                    kind="short",
                    token_index=idx,
                    is_bundled=True,
                    bundle_parent=tok,
                )
            )
            continue

        found.append(FlagToken(raw=tok, name=tok, value=None, kind="short", token_index=idx))

    return found


def detect_current_os_target() -> str:
    """Return default dialect target for the host machine."""
    if os.name == "nt":
        return "windows-ps"
    try:
        sysname = os.uname().sysname.lower()
    except AttributeError:
        return "linux"
    if "darwin" in sysname:
        return "macos"
    return "linux"
