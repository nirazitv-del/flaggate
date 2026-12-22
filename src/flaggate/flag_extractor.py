"""Multi-format CLI `--help` / `-h` / `/?` flag and subcommand extractor.

Supports GNU, Cobra (docker/gh/kubectl/helm), git `-h`, curl `--help all`,
argparse, Click, OpenSSH usage synopses, ffmpeg single-dash options, bsdtar/GNU tar,
and Windows `/?` tools.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Dict, List, Optional, Set

# Matches option pairs or standalone options at the start of a help line:
#   -l, --[no-]local          description
#   -p, --publish list        description
#       --depth <depth>       description
#   -s, --silent              description
_OPT_LINE_RE = re.compile(
    r"^[ \t]{1,12}(?P<spec>(?:-[A-Za-z0-9?@#](?:[ ,|]+|\s+))?--\[no-\][A-Za-z0-9][A-Za-z0-9_.-]*"
    r"|(?:-[A-Za-z0-9?@#](?:[ ,|]+|\s+))?--[A-Za-z0-9][A-Za-z0-9_.-]*"
    r"|-[A-Za-z0-9?@#])"
    r"(?P<tail>.*)$"
)

# Single-dash long flags used by ffmpeg, go, java, terraform, etc.
# e.g. `    -hide_banner       do not show banner` or `  -c:v codec`
_SINGLE_LONG_LINE_RE = re.compile(
    r"^[ \t]{1,8}(?P<flag>-[A-Za-z][A-Za-z0-9_:-]{1,32})(?:[= ](?P<arg><[^>]+>|\[[^\]]+\]|[A-Za-z0-9_.:|/-]+))?(?:[ \t]{2,}(?P<desc>.*))?$"
)

# Windows `/?` style options: `                 /E :: copy subdirectories...`, `  /S    ...`
_WIN_SLASH_LINE_RE = re.compile(
    r"^[ \t]{1,24}(?P<flag>/[A-Za-z?][A-Za-z0-9_-]*)(?::(?P<arg>[^\s]+))?(?:[ \t]+(?:::)?[ \t]*(?P<desc>.*))?$"
)

# Inline multi-option clusters used by bsdtar / help menus:
#   `  -c Create  -r Add/Replace  -t List  -u Update  -x Extract`
_INLINE_MULTI_SHORT_RE = re.compile(r"(?:^|[ \t]{2,})(-[A-Za-z0-9?])(?=[ \t]+[A-Z][a-z])")
# Comma-separated flag list at line start: `  -z, -j, -J, --lzma  Compress archive...`
_COMMA_LIST_RE = re.compile(
    r"^[ \t]{1,16}((?:--?[A-Za-z0-9][A-Za-z0-9_.-]*(?:\s*,\s*))+--?[A-Za-z0-9][A-Za-z0-9_.-]*)(?:[ \t]{2,}(.*))?$"
)

# Synopsis bracketed short-flag clusters: `usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy]`
_USAGE_CLUSTER_RE = re.compile(r"\[-(?P<flags>[A-Za-z0-9]{2,32})\]")
_USAGE_SINGLE_RE = re.compile(r"\[-(?P<flag>[A-Za-z0-9])\s+(?P<arg>[A-Za-z0-9_<>-]+)\]")
_USAGE_LONG_RE = re.compile(r"--(?:\[no-\])?[A-Za-z0-9][A-Za-z0-9_.-]*")
_USAGE_SHORT_ANY_RE = re.compile(r"(?<![A-Za-z0-9-])-(?P<flag>[A-Za-z0-9?])(?![A-Za-z0-9-])")

# Subcommand headers
_CMD_HEADER_RE = re.compile(
    r"^(?:available |management |core |common |additional |github actions |general |other |global |main |optional )?"
    r"(?:sub)?commands?\b.*:\s*$",
    re.IGNORECASE,
)
_OTHER_HEADER_RE = re.compile(r"^[A-Z][A-Za-z0-9 _/-]{1,40}:\s*$")
_SUBCMD_LINE_RE = re.compile(r"^[ \t]{1,6}(?P<name>[a-z][a-z0-9_-]{1,28})(?:,[ \t]*[a-z][a-z0-9_-]*)?[ \t]{2,}(?P<desc>\S.*)$")

_VALUE_HINT_RE = re.compile(
    r"^(?:=\s*\S+|\[=\S+\]|<[^>]+>|\"[^\"]+\"|\{[^{}]+\}|[A-Z][A-Z0-9_:/-]{1,24}(?:\s|$)|"
    r"(?:file|dir|path|name|port|host|url|num|int|str|string|pattern|regex|branch|tag|commit|ref|image|container|msg|message|format|mode|user|key|val|value|list|map|bytes|seconds|timeout|count|level|type|encoding|codec|size|rate|addr|address|arg|args|word|when|command|cmd|text|expr|query|glob|spec|env|id)\b)",
    re.IGNORECASE,
)

# Common English words that must NOT be mistaken for single-dash flags
_NOISE_SINGLE_LONG = frozenset({"-or", "-and", "-not", "-to", "-in", "-of", "-by", "-for", "-as", "-if", "-is", "-it"})


@dataclass
class FlagInfo:
    flag: str
    description: str = ""
    takes_value: bool = False


@dataclass
class HelpSpec:
    binary: str
    flags: Set[str] = field(default_factory=set)
    flag_info: Dict[str, FlagInfo] = field(default_factory=dict)
    value_flags: Set[str] = field(default_factory=set)
    subcommands: Set[str] = field(default_factory=set)
    uses_single_dash_long: bool = False
    uses_windows_slash: bool = False
    raw_char_count: int = 0
    probe_argv: List[str] = field(default_factory=list)

    def has_flag(self, flag: str) -> bool:
        if self.uses_windows_slash and flag.startswith("/"):
            return flag.upper() in self.flags
        return flag in self.flags

    def is_valid_spec(self) -> bool:
        return len(self.flags) >= 2 or len(self.subcommands) >= 2


def _add_flag(
    spec: HelpSpec,
    flag: str,
    desc: str = "",
    takes_value: bool = False,
) -> None:
    if not flag or flag in ("-", "--"):
        return
    if flag.startswith("/") and spec.uses_windows_slash:
        flag = flag.upper()
    spec.flags.add(flag)
    if takes_value:
        spec.value_flags.add(flag)
    existing = spec.flag_info.get(flag)
    clean_desc = " ".join(desc.split())[:140]
    if existing is None:
        spec.flag_info[flag] = FlagInfo(flag=flag, description=clean_desc, takes_value=takes_value)
    else:
        if not existing.description and clean_desc:
            existing.description = clean_desc
        if takes_value:
            existing.takes_value = True


def _detect_takes_value(tail: str) -> tuple[bool, str]:
    """Inspect text immediately after flag name to determine if it accepts a value and extract description."""
    stripped = tail.lstrip()
    if not stripped:
        return False, ""

    # `=ARG  desc`
    if stripped.startswith("="):
        parts = re.split(r"[ \t]{2,}", stripped, maxsplit=1)
        return True, parts[1].strip() if len(parts) > 1 else ""

    # `[=ARG]  desc` (optional value — do not greedily consume next arg)
    if stripped.startswith("[="):
        parts = re.split(r"[ \t]{2,}", stripped, maxsplit=1)
        return False, parts[1].strip() if len(parts) > 1 else ""

    # If separated from flag by 2+ spaces, it's directly a description (no value)
    if re.match(r"^[ \t]{2,}", tail):
        return False, stripped

    # Single space before `<arg>` / `ARG` / `string`
    parts = re.split(r"[ \t]{2,}", stripped, maxsplit=1)
    first_chunk = parts[0].strip()
    rest_desc = parts[1].strip() if len(parts) > 1 else ""

    if len(parts) >= 2 and len(first_chunk) <= 32 and _VALUE_HINT_RE.match(first_chunk):
        return True, rest_desc

    # `<arg>` even with single space before description
    m_angle = re.match(r"^((?:<[^>]+>|\"[^\"]+\"|\{[^{}]+\}))\s+(.*)$", stripped)
    if m_angle:
        return True, m_angle.group(2).strip()

    # Cobra style: `--depth int   desc` or `-p, --publish list   desc`
    m_cobra = re.match(r"^(string|int|int64|uint|float|duration|strings|stringArray|stringSlice|list|map|path|file|dir|url|bytes|bool)\s+(.*)$", stripped)
    if m_cobra and m_cobra.group(1) != "bool":
        return True, m_cobra.group(2).strip()

    if len(first_chunk) <= 20 and first_chunk.isupper() and len(first_chunk) >= 2 and re.match(r"^[A-Z0-9_-]+$", first_chunk):
        return True, rest_desc

    return False, stripped


def extract_help_spec(binary: str, text: str, probe_argv: Optional[List[str]] = None) -> HelpSpec:
    """Parse raw help text into a structured HelpSpec."""
    spec = HelpSpec(
        binary=binary,
        raw_char_count=len(text),
        probe_argv=list(probe_argv or []),
    )
    if not text or not text.strip():
        return spec

    lines = text.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    in_cmd_section = False
    single_dash_long_hits = 0
    slash_hits = 0
    dash_dash_hits = 0
    in_usage = False

    # First pass: detect Windows slash style (`/?`) vs single-dash long (`ffmpeg`, `go`) vs standard POSIX
    for line in lines:
        if re.match(r"^[ \t]{1,24}/[A-Za-z?][A-Za-z0-9_-]*(?::[^\s]+)?(?:[ \t]+|$)", line):
            slash_hits += 1
        if re.match(r"^[ \t]{1,12}(?:-[A-Za-z0-9?],?\s+)?--[A-Za-z0-9]", line):
            dash_dash_hits += 1
        if re.match(r"^[ \t]{1,8}-[A-Za-z][A-Za-z0-9_:-]{2,32}(?:[ \t]{2,}|[ \t]+<|[= ])", line):
            single_dash_long_hits += 1

    if slash_hits >= 4 and slash_hits >= dash_dash_hits:
        spec.uses_windows_slash = True
    if single_dash_long_hits >= 3 and single_dash_long_hits > dash_dash_hits * 2:
        spec.uses_single_dash_long = True

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped:
            in_usage = False
            continue

        # Track usage synopsis lines (including continuation lines)
        if re.match(r"^(?:usage|synopsis):\s*", stripped, re.IGNORECASE):
            in_usage = True
        elif in_usage and raw_line.startswith((" ", "\t")):
            pass
        elif in_usage and not stripped.startswith(("[", "-", "or:")):
            in_usage = False

        if in_usage:
            for mc in _USAGE_CLUSTER_RE.finditer(raw_line):
                for ch in mc.group("flags"):
                    _add_flag(spec, f"-{ch}")
            for ms in _USAGE_SINGLE_RE.finditer(raw_line):
                _add_flag(spec, f"-{ms.group('flag')}", takes_value=True)
            for ml in _USAGE_LONG_RE.finditer(raw_line):
                tok = ml.group(0)
                if "[no-]" in tok:
                    _add_flag(spec, tok.replace("[no-]", ""))
                    _add_flag(spec, tok.replace("[no-]", "no-"))
                else:
                    _add_flag(spec, tok)
            for ma in _USAGE_SHORT_ANY_RE.finditer(raw_line):
                _add_flag(spec, f"-{ma.group('flag')}")

        # Track command/subcommand sections
        if _CMD_HEADER_RE.match(stripped):
            in_cmd_section = True
            continue
        if in_cmd_section and _OTHER_HEADER_RE.match(stripped) and not _CMD_HEADER_RE.match(stripped):
            in_cmd_section = False
        if in_cmd_section:
            ms_cmd = _SUBCMD_LINE_RE.match(raw_line)
            if ms_cmd and not stripped.startswith("-"):
                cand = ms_cmd.group("name").strip()
                if cand not in ("help", "options", "flags", "usage", "examples", "note"):
                    spec.subcommands.add(cand)
                elif cand == "help":
                    spec.subcommands.add(cand)
            continue

        # Windows slash options
        if spec.uses_windows_slash:
            mw = _WIN_SLASH_LINE_RE.match(raw_line)
            if mw:
                flag = mw.group("flag").upper()
                if flag != "/?" and len(flag) <= 18:
                    _add_flag(spec, flag, desc=mw.group("desc") or "", takes_value=bool(mw.group("arg")))
                elif flag == "/?":
                    _add_flag(spec, "/?", desc=mw.group("desc") or "Show help")
                continue

        # Single-dash long options (ffmpeg, go, terraform, java, etc.)
        if spec.uses_single_dash_long:
            msl = _SINGLE_LONG_LINE_RE.match(raw_line)
            if msl:
                flag = msl.group("flag")
                if flag.lower() not in _NOISE_SINGLE_LONG and not flag.startswith("--"):
                    # Guard against prose bullet lines starting with `- word`
                    if not re.match(r"^-[a-z]+$", flag) or msl.group("arg") or msl.group("desc"):
                        _add_flag(
                            spec,
                            flag,
                            desc=msl.group("desc") or "",
                            takes_value=bool(msl.group("arg")),
                        )
                    continue

        # Standard GNU / Cobra / git / argparse / Click lines
        mo = _OPT_LINE_RE.match(raw_line)
        if mo:
            spec_text = mo.group("spec").strip()
            tail = mo.group("tail")
            takes_val, desc = _detect_takes_value(tail)

            # Ignore prose bullet lines like `- item   something` unless it clearly looks like a flag
            if spec_text.startswith("-") and not spec_text.startswith("--") and len(spec_text) == 2:
                if not tail.startswith((" ", "\t", "=", "<", "[")) and tail:
                    continue
                if re.match(r"^[ \t]+(?:is|are|to|for|the|a|an|if|in|on|of|and|or)\b", tail) and not re.match(r"^[ \t]{2,}", tail):
                    continue

            # Split paired `-s, --long` or `-s | --long` or `-s --long`
            parts = [p.strip() for p in re.split(r"[,| ]+", spec_text) if p.strip().startswith("-")]
            for part in parts:
                if "[no-]" in part:
                    pos = part.replace("[no-]", "")
                    neg = part.replace("[no-]", "no-")
                    _add_flag(spec, pos, desc=desc, takes_value=takes_val)
                    _add_flag(spec, neg, desc=f"Negate {pos}", takes_value=False)
                else:
                    # Clean trailing punctuation like commas or colons
                    clean_flag = part.rstrip(",:;.")
                    if clean_flag and re.match(r"^--?[A-Za-z0-9?@#][A-Za-z0-9_.:-]*$", clean_flag):
                        _add_flag(spec, clean_flag, desc=desc, takes_value=takes_val)

    # Second pass: catch comma-separated flag lists (`-z, -j, -J, --lzma  desc`)
    # and inline bsdtar-style mode lines (`  -c Create  -r Add/Replace  -x Extract`).
    for raw_line in lines:
        m_comma = _COMMA_LIST_RE.match(raw_line)
        if m_comma:
            head = m_comma.group(1)
            desc = m_comma.group(2) or ""
            for tok in re.findall(r"--?[A-Za-z0-9][A-Za-z0-9_.-]*", head):
                if tok.startswith("--") or len(tok) == 2:
                    _add_flag(spec, tok, desc=desc)
        if not spec.uses_windows_slash and re.match(r"^[ \t]{1,8}-[A-Za-z0-9?][ \t]+[A-Z][a-z]", raw_line):
            short_hits = _INLINE_MULTI_SHORT_RE.findall(raw_line)
            if len(short_hits) >= 2:
                for tok in short_hits:
                    _add_flag(spec, tok)
        m_multi = re.match(r"^[ \t]{1,10}((?:--?[A-Za-z0-9][A-Za-z0-9_.-]*(?:,\s*|\s+))+)(?:[= ]<[^>]+>)?[ \t]{2,}(.*)$", raw_line)
        if m_multi:
            head = m_multi.group(1)
            desc = m_multi.group(2)
            for tok in re.findall(r"--?(?:\[no-\])?[A-Za-z0-9][A-Za-z0-9_.-]*", head):
                if tok.startswith("--") or len(tok) == 2:
                    if "[no-]" in tok:
                        _add_flag(spec, tok.replace("[no-]", ""), desc=desc)
                        _add_flag(spec, tok.replace("[no-]", "no-"), desc=f"Negate {tok.replace('[no-]', '')}")
                    else:
                        _add_flag(spec, tok, desc=desc)

    # Catch `git` / `bsdtar` `usage:` subcommands when `git help -a` or top-level `git --help` runs
    for raw_line in lines:
        m_git = re.match(r"^[ \t]{3,6}([a-z][a-z0-9-]{1,26})[ \t]{3,}([A-Z].*)$", raw_line)
        if m_git and in_cmd_section:
            spec.subcommands.add(m_git.group(1))

    # Always recognize universal help/version flags if help text itself exists
    if spec.flags and not spec.uses_windows_slash:
        if "--help" in text:
            spec.flags.add("--help")
        if re.search(r"(?<![A-Za-z0-9-])-h(?![A-Za-z0-9-])", text):
            spec.flags.add("-h")

    return spec


def merge_specs(primary: HelpSpec, secondary: HelpSpec) -> HelpSpec:
    """Merge secondary help spec (e.g. parent command global flags) into primary."""
    merged = HelpSpec(
        binary=primary.binary,
        flags=set(primary.flags) | set(secondary.flags),
        flag_info={**secondary.flag_info, **primary.flag_info},
        value_flags=set(primary.value_flags) | set(secondary.value_flags),
        subcommands=set(primary.subcommands) | set(secondary.subcommands),
        uses_single_dash_long=primary.uses_single_dash_long or secondary.uses_single_dash_long,
        uses_windows_slash=primary.uses_windows_slash or secondary.uses_windows_slash,
        raw_char_count=max(primary.raw_char_count, secondary.raw_char_count),
        probe_argv=list(primary.probe_argv or secondary.probe_argv),
    )
    return merged
