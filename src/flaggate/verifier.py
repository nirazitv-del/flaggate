"""Core FlagGate command verifier combining dialect rules and live help probes."""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Dict, List, Optional

from .dialects import DialectFinding, check_dialect
from .flag_extractor import HelpSpec
from .help_probe import probe_binary_help
from .matcher import suggest_flags, suggest_subcommands
from .parser import (
    ParsedCommand,
    detect_current_os_target,
    extract_flag_tokens,
    parse_commands,
)

# Binaries whose flags end once a target script/image/host positional argument appears
STOP_AFTER_FIRST_POSITIONAL = frozenset({"python", "python3", "py", "node", "ruby", "php", "ssh"})
STOP_AFTER_DOCKER_SUBS = frozenset({"run", "exec", "create"})

# Default single-dash short flags that take values on well-known tools (fallback when help text omits hint)
KNOWN_VALUE_SHORTS = {
    "git": frozenset({"-C", "-c", "-m", "-F", "-u", "-b", "-B", "-n", "-o"}),
    "curl": frozenset({"-X", "-H", "-d", "-o", "-u", "-A", "-e", "-b", "-c", "-w", "-T", "-F", "-m", "-x"}),
    "tar": frozenset({"-f", "-C", "-T", "-X"}),
    "ssh": frozenset({"-p", "-i", "-l", "-o", "-L", "-R", "-D", "-J", "-F", "-c", "-b", "-E"}),
    "scp": frozenset({"-P", "-i", "-l", "-o", "-F", "-c", "-J"}),
    "docker": frozenset({"-p", "-e", "-v", "-w", "-u", "-m", "-c", "-n", "-t", "-f", "--name", "--network", "--env", "--volume", "--publish", "--entrypoint", "--platform", "--workdir", "--user", "--mount", "--label", "--memory", "--cpus"}),
    "pip": frozenset({"-r", "-c", "-i", "-f", "-t", "-e", "--requirement", "--constraint", "--index-url", "--extra-index-url", "--find-links", "--target"}),
    "ffmpeg": frozenset({"-i", "-c", "-codec", "-b", "-r", "-s", "-t", "-ss", "-to", "-f", "-vf", "-af", "-filter_complex", "-map", "-crf", "-preset", "-pix_fmt", "-ar", "-ac", "-ab"}),
}


@dataclass
class Issue:
    severity: str  # "error" | "warn" | "info"
    code: str
    token: str
    message: str
    suggestion: Optional[str] = None
    source: str = "live-help"  # "live-help" | "dialect"


@dataclass
class CommandVerdict:
    command: str
    binary: str
    status: str  # "pass" | "fail" | "warn" | "unverified"
    probe_status: str
    target_os: str
    line_no: int = 1
    issues: List[Issue] = field(default_factory=list)
    resolved_path: Optional[str] = None
    subcommands_checked: List[str] = field(default_factory=list)
    checked_flags: List[str] = field(default_factory=list)
    from_cache: bool = False
    elapsed_ms: float = 0.0
    full_help_tokens_est: int = 0
    compact_hint_tokens_est: int = 0
    est_tokens_saved: int = 0
    note: str = ""

    def compact_hint(self) -> str:
        """Minimal 1-line-per-issue hint designed for LLM/hook injection."""
        if not self.issues:
            return f"OK: {self.binary} flags verified locally."
        parts: List[str] = []
        for iss in self.issues:
            fix = f" -> try {iss.suggestion}" if iss.suggestion else ""
            parts.append(f"[{iss.severity.upper()}] {iss.token}: {iss.message}{fix}")
        return f"FlagGate ({self.command}): " + " | ".join(parts)

    def to_dict(self) -> Dict[str, object]:
        return {
            "command": self.command,
            "binary": self.binary,
            "status": self.status,
            "probe_status": self.probe_status,
            "target_os": self.target_os,
            "line_no": self.line_no,
            "resolved_path": self.resolved_path,
            "subcommands_checked": self.subcommands_checked,
            "checked_flags": self.checked_flags,
            "from_cache": self.from_cache,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "full_help_tokens_est": self.full_help_tokens_est,
            "compact_hint_tokens_est": self.compact_hint_tokens_est,
            "est_tokens_saved": self.est_tokens_saved,
            "note": self.note,
            "issues": [
                {
                    "severity": i.severity,
                    "code": i.code,
                    "token": i.token,
                    "message": i.message,
                    "suggestion": i.suggestion,
                    "source": i.source,
                }
                for i in self.issues
            ],
        }


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, round(len(text) / 4))


def _slice_owned_args(cmd: ParsedCommand, spec: HelpSpec, used_subcmds: List[str]) -> List[str]:
    """Return only the arg slice that belongs to this binary/subcommand (skip container/script args)."""
    args = cmd.tokens[cmd.arg_start_index :]

    # Skip matched subcommands at the start
    start = 0
    for sc in used_subcmds:
        if start < len(args) and args[start] == sc:
            start += 1
    args = args[start:]

    # Special case: `git -C <dir> <subcmd> ...` skips global options before subcommand
    if cmd.binary_norm == "git" and used_subcmds:
        try:
            sub_idx = cmd.tokens.index(used_subcmds[0], cmd.arg_start_index)
            args = cmd.tokens[sub_idx + 1 :]
        except ValueError:
            pass

    val_flags = set(spec.value_flags) | set(KNOWN_VALUE_SHORTS.get(cmd.binary_norm, frozenset()))
    if cmd.module_mode:
        val_flags |= set(KNOWN_VALUE_SHORTS.get(cmd.module_mode.lower(), frozenset()))

    # Stop parsing flags once a script/image/remote-host positional argument appears
    stop_on_positional = False
    if cmd.binary_norm in STOP_AFTER_FIRST_POSITIONAL and not cmd.module_mode:
        stop_on_positional = True
    if cmd.binary_norm == "docker" and used_subcmds and used_subcmds[-1] in STOP_AFTER_DOCKER_SUBS:
        stop_on_positional = True

    if not stop_on_positional:
        # Still skip values of value-taking flags so `-m "--not-a-flag"` isn't flagged
        filtered: List[str] = []
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--":
                break
            filtered.append(tok)
            if tok in val_flags and "=" not in tok and i + 1 < len(args):
                i += 2
                continue
            i += 1
        return filtered

    owned: List[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            break
        if tok in ("-c", "-e", "--eval", "-p") and cmd.binary_norm in ("python", "python3", "py", "node", "ruby", "php"):
            owned.append(tok)
            break
        if tok.startswith("-"):
            owned.append(tok)
            if tok in val_flags and "=" not in tok and i + 1 < len(args):
                i += 2
                continue
            i += 1
            continue
        # First true positional = script / image / host; subsequent flags belong to it!
        break
    return owned


def _extract_candidate_subcmds(cmd: ParsedCommand) -> List[str]:
    """Pull up to 2 leading positional tokens that look like subcommands."""
    args = cmd.tokens[cmd.arg_start_index :]
    if cmd.binary_norm == "git":
        # Skip global git flags (`-C path`, `-c k=v`, `--git-dir path`)
        i = 0
        while i < len(args):
            t = args[i]
            if t in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
                i += 2
                continue
            if t.startswith("-"):
                i += 1
                continue
            return [t] if "/" not in t and "\\" not in t and "." not in t else []
        return []

    subs: List[str] = []
    for tok in args:
        if tok.startswith("-"):
            break
        if "/" in tok or "\\" in tok or ":" in tok or "." in tok or "=" in tok:
            break
        if tok.replace("-", "").replace("_", "").isalnum():
            subs.append(tok)
        else:
            break
        if len(subs) == 2:
            break
    return subs


def _check_flag_bundle(bundle: str, spec: HelpSpec, value_flags: set[str], binary_norm: str) -> List[str]:
    """Validate a bundled short-flag token like `-sSL`, `-rf`, `-p8080`, `-mfix`.

    Returns list of individual invalid short flags (empty if valid).
    """
    # Tools like `tar` often allow old-style bundled flags like `-zcvf`
    chars = bundle[1:]
    bad: List[str] = []
    i = 0
    while i < len(chars):
        ch = chars[i]
        sf = f"-{ch}"
        if spec.has_flag(sf):
            if sf in value_flags:
                # Rest of bundle is the value (e.g. `-p8080`, `-mfix`, `-n5`, `-farchive.tar`)
                break
            i += 1
            continue
        # Special case: curl allows `-L`, `-s`, `-S`, etc. — flag unknown char
        bad.append(sf)
        i += 1
    return bad


def verify_parsed_command(
    cmd: ParsedCommand,
    target_os: str = "auto",
    use_cache: bool = True,
    probe_any: bool = False,
) -> CommandVerdict:
    """Verify a single ParsedCommand against dialect rules and local binary `--help`."""
    t0 = time.perf_counter()
    eff_target = detect_current_os_target() if target_os == "auto" else target_os
    issues: List[Issue] = []
    seen_tokens: set[str] = set()

    # 1. Zero-exec dialect & known-hallucination rules
    d_findings: List[DialectFinding] = check_dialect(cmd, eff_target)
    for df in d_findings:
        issues.append(
            Issue(
                severity=df.severity,
                code=df.code,
                token=df.token,
                message=df.message,
                suggestion=df.suggestion,
                source="dialect",
            )
        )
        seen_tokens.add(df.token)

    # 2. Skip live probing for pure PowerShell alias errors on Windows PS (e.g. `rm -rf`, `curl -sSL`)
    skip_live = any(df.code.startswith(("ps-", "cmd-")) for df in d_findings)

    # If user targets a different OS than the host, skip live host probing for cross-OS dialect checks
    host_target = detect_current_os_target()
    cross_os = eff_target != host_target and target_os != "auto"

    probe_status = "skipped"
    resolved_path: Optional[str] = None
    used_subcmds: List[str] = []
    checked_flags: List[str] = []
    from_cache = False
    full_help_tokens = 0
    note = ""

    if not skip_live and not cross_os:
        cand_subs = _extract_candidate_subcmds(cmd)
        probe = probe_binary_help(
            cmd.binary,
            cmd.binary_norm,
            subcmds=cand_subs,
            module_mode=cmd.module_mode,
            use_cache=use_cache,
            probe_any=probe_any,
        )
        probe_status = probe.status
        resolved_path = probe.resolved_path
        used_subcmds = probe.used_subcmds
        from_cache = probe.from_cache
        note = probe.message

        if probe.status == "unknown_subcmd" and probe.unknown_subcmd:
            sugs = suggest_subcommands(probe.unknown_subcmd, probe.parent_subcommands, limit=3)
            issues.append(
                Issue(
                    severity="error",
                    code="unknown-subcommand",
                    token=probe.unknown_subcmd,
                    message=f"`{probe.unknown_subcmd}` is not a valid `{cmd.binary_norm}` subcommand on this machine.",
                    suggestion=", ".join(sugs) if sugs else None,
                    source="live-help",
                )
            )
            if probe.spec:
                full_help_tokens = _estimate_tokens("x" * probe.spec.raw_char_count)

        elif probe.status == "ok" and probe.spec is not None:
            spec = probe.spec
            full_help_tokens = _estimate_tokens("x" * spec.raw_char_count)
            val_flags = set(spec.value_flags) | set(KNOWN_VALUE_SHORTS.get(cmd.binary_norm, frozenset()))
            if cmd.module_mode:
                val_flags |= set(KNOWN_VALUE_SHORTS.get(cmd.module_mode.lower(), frozenset()))

            owned_args = _slice_owned_args(cmd, spec, used_subcmds)
            ftokens = extract_flag_tokens(
                owned_args,
                binary_norm=cmd.binary_norm,
                allow_single_dash_long=spec.uses_single_dash_long,
            )

            # Edge case: `git log -n 5` or `head -10` are handled; `tar` legacy `tar xzf file` ignored cleanly
            for ft in ftokens:
                if ft.name in seen_tokens:
                    continue

                if ft.kind == "long":
                    checked_flags.append(ft.name)
                    if not spec.has_flag(ft.name):
                        # Accept Python argparse unambiguous long-flag prefix match? Only keep strict for `--foo`
                        sugs = suggest_flags(ft.name, spec.flags, limit=3)
                        issues.append(
                            Issue(
                                severity="error",
                                code="unknown-flag",
                                token=ft.name,
                                message=f"`{ft.name}` is not supported by your local `{spec.binary}`{' ' + ' '.join(used_subcmds) if used_subcmds else ''}.",
                                suggestion=", ".join(sugs) if sugs else None,
                                source="live-help",
                            )
                        )
                        seen_tokens.add(ft.name)

                elif ft.kind == "single_long":
                    checked_flags.append(ft.name)
                    if not spec.has_flag(ft.name):
                        sugs = suggest_flags(ft.name, spec.flags, limit=3)
                        issues.append(
                            Issue(
                                severity="error",
                                code="unknown-flag",
                                token=ft.name,
                                message=f"`{ft.name}` is not supported by your local `{spec.binary}`.",
                                suggestion=", ".join(sugs) if sugs else None,
                                source="live-help",
                            )
                        )
                        seen_tokens.add(ft.name)

                elif ft.kind == "slash":
                    checked_flags.append(ft.name)
                    if not spec.has_flag(ft.name):
                        sugs = suggest_flags(ft.name, spec.flags, limit=3)
                        issues.append(
                            Issue(
                                severity="error",
                                code="unknown-flag",
                                token=ft.name,
                                message=f"`{ft.name}` is not supported by your local `{spec.binary}`.",
                                suggestion=", ".join(sugs) if sugs else None,
                                source="live-help",
                            )
                        )
                        seen_tokens.add(ft.name)

                elif ft.kind == "short" and not ft.is_bundled:
                    checked_flags.append(ft.name)
                    if not spec.has_flag(ft.name):
                        sugs = suggest_flags(ft.name, spec.flags, limit=3)
                        issues.append(
                            Issue(
                                severity="error",
                                code="unknown-flag",
                                token=ft.name,
                                message=f"`{ft.name}` is not supported by your local `{spec.binary}`{' ' + ' '.join(used_subcmds) if used_subcmds else ''}.",
                                suggestion=", ".join(sugs) if sugs else None,
                                source="live-help",
                            )
                        )
                        seen_tokens.add(ft.name)

                elif ft.kind == "short" and ft.is_bundled:
                    # First check if the literal token exists as a single-dash flag (e.g. `-verbose`, `-hide_banner`)
                    if spec.has_flag(ft.name):
                        checked_flags.append(ft.name)
                        continue
                    # For `curl`/`tar`/`git`/`docker` etc., expand bundled short flags (`-sSL`, `-xzf`, `-p8080`)
                    bad_chars = _check_flag_bundle(ft.name, spec, val_flags, cmd.binary_norm)
                    checked_flags.append(ft.name)
                    if bad_chars:
                        # Avoid flagging obvious long single-dash words if tool might support undocumented options
                        sugs = suggest_flags(ft.name if len(bad_chars) > 1 else bad_chars[0], spec.flags, limit=3)
                        bad_label = ", ".join(bad_chars)
                        issues.append(
                            Issue(
                                severity="error",
                                code="unknown-flag",
                                token=ft.name,
                                message=f"Unknown flag(s) {bad_label} in `{ft.name}` for local `{spec.binary}`{' ' + ' '.join(used_subcmds) if used_subcmds else ''}.",
                                suggestion=", ".join(sugs) if sugs else None,
                                source="live-help",
                            )
                        )
                        seen_tokens.add(ft.name)
    elif cross_os:
        note = f"Cross-OS mode ({eff_target} on {host_target} host): dialect rules checked; live host probing skipped."

    has_error = any(i.severity == "error" for i in issues)
    has_warn = any(i.severity == "warn" for i in issues)
    if has_error:
        status = "fail"
    elif has_warn:
        status = "warn"
    elif probe_status == "ok":
        status = "pass"
    else:
        status = "unverified"

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    verdict = CommandVerdict(
        command=cmd.raw,
        binary=cmd.binary,
        status=status,
        probe_status=probe_status,
        target_os=eff_target,
        line_no=cmd.line_no,
        issues=issues,
        resolved_path=resolved_path,
        subcommands_checked=used_subcmds,
        checked_flags=checked_flags,
        from_cache=from_cache,
        elapsed_ms=elapsed_ms,
        full_help_tokens_est=full_help_tokens,
        note=note,
    )
    hint = verdict.compact_hint()
    verdict.compact_hint_tokens_est = _estimate_tokens(hint)
    verdict.est_tokens_saved = max(0, full_help_tokens - verdict.compact_hint_tokens_est) if full_help_tokens else 0
    return verdict


def verify_command(
    command: str,
    target_os: str = "auto",
    use_cache: bool = True,
    probe_any: bool = False,
) -> List[CommandVerdict]:
    """Parse and verify one shell command (including chained `&&` / `|` commands)."""
    cmds = parse_commands(command, strip_prompts=True)
    return [verify_parsed_command(c, target_os=target_os, use_cache=use_cache, probe_any=probe_any) for c in cmds]


def verify_commands(
    commands: List[str],
    target_os: str = "auto",
    use_cache: bool = True,
    probe_any: bool = False,
) -> List[CommandVerdict]:
    verdicts: List[CommandVerdict] = []
    for c in commands:
        verdicts.extend(verify_command(c, target_os=target_os, use_cache=use_cache, probe_any=probe_any))
    return verdicts


def verify_markdown(
    text: str,
    target_os: str = "auto",
    use_cache: bool = True,
    probe_any: bool = False,
) -> List[CommandVerdict]:
    """Extract shell commands from Markdown / LLM output and verify each one."""
    from .markdown_scan import extract_shell_commands

    extracted = extract_shell_commands(text)
    verdicts: List[CommandVerdict] = []
    for item in extracted:
        for parsed in parse_commands(item.command, strip_prompts=True):
            parsed.line_no = item.line_no
            verdicts.append(verify_parsed_command(parsed, target_os=target_os, use_cache=use_cache, probe_any=probe_any))
    return verdicts
