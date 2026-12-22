"""Safe, offline local binary `--help` prober with persistent disk caching.

Security posture:
- NEVER executes the user's or LLM's command.
- Uses `subprocess.run(..., shell=False)` with strict timeout and offline env vars.
- Only probes binaries in `SAFE_PROBE_ALLOWLIST` unless `probe_any=True` is explicitly set.
- Explicitly blocks shell builtins and destructive/interpreter binaries from probing.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
from typing import Dict, List, Optional, Tuple

from .flag_extractor import FlagInfo, HelpSpec, extract_help_spec, merge_specs

CACHE_SCHEMA_VERSION = "2"
CACHE_TTL_SECONDS = 7 * 24 * 3600  # 7 days (also invalidated by mtime/size change)
PROBE_TIMEOUT_SECONDS = 3.0
MAX_OUTPUT_CHARS = 250_000

# Git's `-h` output intentionally omits revision-walk and diff-formatting options
# shared by `git log`, `git show`, `git rev-list`, `git format-patch`, etc.
GIT_REV_SUBCMDS = frozenset(
    {"log", "show", "whatchanged", "rev-list", "shortlog", "format-patch", "reflog", "blame"}
)
GIT_IMPLICIT_REV_FLAGS = frozenset(
    {
        "-n", "--max-count", "--skip", "--since", "--after", "--until", "--before",
        "--author", "--committer", "--grep", "--all-match", "--invert-grep",
        "-i", "--regexp-ignore-case", "-E", "--extended-regexp", "-F", "--fixed-strings",
        "-P", "--perl-regexp", "--all", "--branches", "--tags", "--remotes", "--glob",
        "--exclude", "--reflog", "--walk-reflogs", "-g", "--first-parent", "--merges",
        "--no-merges", "--min-parents", "--max-parents", "--no-min-parents",
        "--no-max-parents", "--reverse", "--topo-order", "--date-order",
        "--author-date-order", "--simplify-by-decoration", "--cherry", "--cherry-pick",
        "--cherry-mark", "--left-only", "--right-only", "--left-right", "--boundary",
        "--ancestry-path", "--follow", "--full-history", "--dense", "--sparse",
        "--oneline", "--pretty", "--format", "--abbrev-commit", "--no-abbrev-commit",
        "--graph", "--decorate", "--no-decorate", "--date", "--relative-date",
        "--source", "--show-signature", "--stat", "--shortstat", "--numstat",
        "--summary", "--compact-summary", "--patch", "-p", "-s", "--no-patch",
        "--name-only", "--name-status", "--color", "--no-color", "--color-words",
        "--word-diff", "--word-diff-regex", "--raw", "-U", "--unified", "-w",
        "--ignore-all-space", "-b", "--ignore-space-change", "--ignore-blank-lines",
        "-S", "-G", "--pickaxe-all", "--pickaxe-regex", "--diff-filter",
        "--find-renames", "-M", "--find-copies", "-C", "--no-renames", "--check",
        "--exit-code", "--quiet", "-q", "--full-index", "--abbrev", "--no-ext-diff",
        "--ext-diff", "--patience", "--histogram", "--minimal", "--stdin", "--no-walk",
        "--cached", "--staged", "--no-index", "--no-pager", "--no-notes", "--notes",
        "--encoding", "--expand-tabs", "--no-expand-tabs", "-c", "--cc", "-m",
        "--parents", "--children", "--single-worktree", "--since-as-filter",
    }
)
GIT_IMPLICIT_VALUE_FLAGS = frozenset(
    {
        "-n", "--max-count", "--skip", "--since", "--after", "--until", "--before",
        "--author", "--committer", "--grep", "--branches", "--tags", "--remotes",
        "--glob", "--exclude", "--pretty", "--format", "--date", "-U", "--unified",
        "-S", "-G", "--diff-filter", "--encoding", "--word-diff-regex",
    }
)

SHELL_BUILTINS = frozenset(
    {
        "cd",
        "export",
        "set",
        "unset",
        "alias",
        "unalias",
        "echo",
        "printf",
        "source",
        ".",
        "exit",
        "return",
        "true",
        "false",
        "test",
        "[",
        "read",
        "shift",
        "trap",
        "eval",
        "exec",
        "type",
        "command",
        "builtin",
        "ulimit",
        "umask",
        "pwd",
        "pushd",
        "popd",
        "dirs",
        "wait",
        "jobs",
        "fg",
        "bg",
        "history",
        "hash",
        "for",
        "while",
        "if",
        "then",
        "else",
        "fi",
        "do",
        "done",
        "case",
        "esac",
        "select",
        "local",
        "declare",
        "readonly",
    }
)

NEVER_PROBE = frozenset(
    {
        "rm",
        "rmdir",
        "del",
        "erase",
        "format",
        "mkfs",
        "fdisk",
        "diskpart",
        "dd",
        "shutdown",
        "reboot",
        "poweroff",
        "halt",
        "kill",
        "killall",
        "pkill",
        "taskkill",
        "passwd",
        "su",
        "sudo",
        "doas",
        "eval",
        "exec",
        "sh",
        "bash",
        "zsh",
        "fish",
        "cmd",
        "powershell",
        "pwsh",
        "bcdedit",
        "reg",
        "chmod",
        "chown",
        "chgrp",
        "mount",
        "umount",
        "iptables",
        "userdel",
        "groupdel",
        "wipefs",
    }
)

SAFE_PROBE_ALLOWLIST = frozenset(
    {
        # VCS & GitHub
        "git",
        "gh",
        "glab",
        "svn",
        "hg",
        # Languages / runtimes / pkg managers
        "python",
        "python3",
        "py",
        "pip",
        "pip3",
        "pipx",
        "uv",
        "poetry",
        "conda",
        "pytest",
        "ruff",
        "mypy",
        "black",
        "flake8",
        "node",
        "npm",
        "npx",
        "pnpm",
        "yarn",
        "bun",
        "deno",
        "tsc",
        "eslint",
        "prettier",
        "vite",
        "go",
        "cargo",
        "rustc",
        "rustup",
        "java",
        "javac",
        "mvn",
        "gradle",
        "dotnet",
        "gcc",
        "clang",
        "make",
        "cmake",
        "ninja",
        "ruby",
        "gem",
        "bundle",
        "php",
        "composer",
        # Containers / Cloud / Infra
        "docker",
        "podman",
        "kubectl",
        "helm",
        "terraform",
        "tofu",
        "ansible",
        "ansible-playbook",
        "aws",
        "gcloud",
        "az",
        "flyctl",
        "fly",
        "vercel",
        "netlify",
        "wrangler",
        "supabase",
        # Networking / archives / media / data
        "curl",
        "wget",
        "ssh",
        "scp",
        "sftp",
        "rsync",
        "tar",
        "zip",
        "unzip",
        "7z",
        "gzip",
        "bzip2",
        "xz",
        "openssl",
        "ffmpeg",
        "ffprobe",
        "magick",
        "convert",
        "pandoc",
        "yt-dlp",
        "jq",
        "yq",
        "sqlite3",
        "psql",
        "mysql",
        "redis-cli",
        "mongosh",
        # Search / inspection / text
        "rg",
        "fd",
        "fzf",
        "bat",
        "exa",
        "eza",
        "lsd",
        "grep",
        "sed",
        "awk",
        "gawk",
        "find",
        "xargs",
        "sort",
        "head",
        "tail",
        "wc",
        "cut",
        "tr",
        "diff",
        "patch",
        "tree",
        "stat",
        "readlink",
        "realpath",
        "date",
        "du",
        "df",
        "ps",
        "lsof",
        "systemctl",
        "journalctl",
        "ip",
        "ss",
        # Windows native tools
        "findstr",
        "robocopy",
        "winget",
        "netstat",
        "ipconfig",
        "certutil",
        "where",
        "xcopy",
        "tasklist",
        "icacls",
        "netsh",
        "schtasks",
    }
)

SAFE_PYTHON_MODULES = frozenset(
    {
        "pip",
        "venv",
        "pytest",
        "unittest",
        "json.tool",
        "http.server",
        "zipfile",
        "tarfile",
        "ruff",
        "mypy",
        "black",
        "flake8",
        "build",
        "twine",
        "uvicorn",
        "gunicorn",
        "flask",
        "sqlite3",
        "doctest",
        "cprofile",
        "timeit",
    }
)

WINDOWS_HELP_FLAG_BINARIES = frozenset(
    {
        "findstr",
        "robocopy",
        "netstat",
        "ipconfig",
        "certutil",
        "xcopy",
        "tasklist",
        "icacls",
        "netsh",
        "schtasks",
        "where",
    }
)


def _cache_dir() -> pathlib.Path:
    override = os.environ.get("FLAGGATE_CACHE_DIR")
    if override:
        return pathlib.Path(override)
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(pathlib.Path.home() / "AppData" / "Local")
        primary = pathlib.Path(base) / "flaggate" / "cache"
    else:
        xdg = os.environ.get("XDG_CACHE_HOME") or str(pathlib.Path.home() / ".cache")
        primary = pathlib.Path(xdg) / "flaggate"
    try:
        primary.mkdir(parents=True, exist_ok=True)
        return primary
    except OSError:
        return pathlib.Path(tempfile.gettempdir()) / "flaggate-cache"


def clear_cache() -> int:
    """Remove cached help specs. Returns number of files deleted."""
    cdir = _cache_dir()
    if not cdir.exists():
        return 0
    count = 0
    for item in cdir.glob("*.json"):
        try:
            item.unlink()
            count += 1
        except OSError:
            pass
    return count


def _safe_env() -> Dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "NO_COLOR": "1",
            "TERM": "dumb",
            "PAGER": "cat",
            "GIT_PAGER": "cat",
            "MANPAGER": "cat",
            "LESS": "-FRX",
            "CI": "1",
            "npm_config_update_notifier": "false",
            "NPM_CONFIG_UPDATE_NOTIFIER": "false",
            "GH_NO_UPDATE_NOTIFIER": "1",
            "DOCKER_CLI_HINTS": "false",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "LC_ALL": "C",
        }
    )
    return env


def _resolve_binary(binary: str, binary_norm: str) -> Optional[str]:
    found = shutil.which(binary)
    if found:
        return found
    if os.name == "nt" and binary_norm == "curl":
        return shutil.which("curl.exe")
    if binary_norm == "python3":
        return shutil.which("python")
    return None


def _run_probe(argv: List[str]) -> Tuple[int, str]:
    try:
        proc = subprocess.run(
            argv,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=PROBE_TIMEOUT_SECONDS,
            env=_safe_env(),
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or ""))[:MAX_OUTPUT_CHARS]
        return proc.returncode, out
    except (OSError, subprocess.SubprocessError):
        return -1, ""


def _cache_key(resolved_path: str, probe_argv: List[str]) -> str:
    try:
        st = os.stat(resolved_path)
        meta = f"{st.st_mtime_ns}:{st.st_size}"
    except OSError:
        meta = "0:0"
    raw = json.dumps(
        {"v": CACHE_SCHEMA_VERSION, "path": resolved_path, "meta": meta, "argv": probe_argv},
        sort_keys=True,
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _load_cached(key: str) -> Optional[HelpSpec]:
    path = _cache_dir() / f"{key}.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if time.time() - data.get("ts", 0) > CACHE_TTL_SECONDS:
            return None
        spec = HelpSpec(
            binary=data["binary"],
            flags=set(data["flags"]),
            flag_info={
                k: FlagInfo(flag=v["flag"], description=v.get("description", ""), takes_value=v.get("takes_value", False))
                for k, v in data.get("flag_info", {}).items()
            },
            value_flags=set(data.get("value_flags", [])),
            subcommands=set(data.get("subcommands", [])),
            uses_single_dash_long=bool(data.get("uses_single_dash_long", False)),
            uses_windows_slash=bool(data.get("uses_windows_slash", False)),
            raw_char_count=int(data.get("raw_char_count", 0)),
            probe_argv=list(data.get("probe_argv", [])),
        )
        return spec
    except (OSError, KeyError, ValueError, TypeError):
        return None


def _save_cached(key: str, spec: HelpSpec) -> None:
    try:
        cdir = _cache_dir()
        cdir.mkdir(parents=True, exist_ok=True)
        payload = {
            "ts": time.time(),
            "binary": spec.binary,
            "flags": sorted(spec.flags),
            "flag_info": {
                k: {"flag": v.flag, "description": v.description, "takes_value": v.takes_value}
                for k, v in spec.flag_info.items()
            },
            "value_flags": sorted(spec.value_flags),
            "subcommands": sorted(spec.subcommands),
            "uses_single_dash_long": spec.uses_single_dash_long,
            "uses_windows_slash": spec.uses_windows_slash,
            "raw_char_count": spec.raw_char_count,
            "probe_argv": spec.probe_argv,
        }
        (cdir / f"{key}.json").write_text(json.dumps(payload), encoding="utf-8")
    except OSError:
        pass


def _probe_attempts(resolved: str, binary_norm: str, subcmds: List[str], module_mode: Optional[str]) -> List[List[str]]:
    if module_mode:
        base = [resolved, "-m", module_mode]
        attempts: List[List[str]] = []
        if len(subcmds) >= 1:
            attempts.append(base + [subcmds[0], "--help"])
            attempts.append(base + [subcmds[0], "-h"])
        attempts.append(base + ["--help"])
        return attempts

    if binary_norm == "git":
        if subcmds:
            return [[resolved, subcmds[0], "-h"], [resolved, "help", "-a"]]
        return [[resolved, "help", "-a"], [resolved, "--help"]]

    if binary_norm == "curl":
        return [[resolved, "--help", "all"], [resolved, "--help"], [resolved, "-h"]]

    if binary_norm == "ffmpeg":
        return [[resolved, "-hide_banner", "-h", "long"], [resolved, "-hide_banner", "-h"]]

    if binary_norm in ("ssh", "scp", "sftp"):
        # OpenSSH prints full usage synopsis on stderr when given `-?` or no args
        return [[resolved, "-?"], [resolved]]

    if binary_norm in WINDOWS_HELP_FLAG_BINARIES:
        return [[resolved, "/?"]]

    if binary_norm == "go":
        if subcmds:
            return [[resolved, "help", subcmds[0]], [resolved, "help"]]
        return [[resolved, "help"]]

    if binary_norm == "docker":
        attempts = []
        if len(subcmds) >= 2:
            attempts.append([resolved, subcmds[0], subcmds[1], "--help"])
        if len(subcmds) >= 1:
            attempts.append([resolved, subcmds[0], "--help"])
        attempts.append([resolved, "--help"])
        return attempts

    attempts = []
    if len(subcmds) >= 2:
        attempts.append([resolved, subcmds[0], subcmds[1], "--help"])
    if len(subcmds) >= 1:
        attempts.append([resolved, subcmds[0], "--help"])
    attempts.append([resolved, "--help"])
    attempts.append([resolved, "-h"])
    return attempts


def _looks_like_unknown_subcmd(text: str) -> bool:
    low = text.lower()
    return any(
        needle in low
        for needle in (
            "is not a git command",
            "is not a docker command",
            "unknown command",
            "unknown subcommand",
            "invalid choice:",
            "no such command",
            "unrecognized command",
            "unknown help topic",
        )
    )


class ProbeResult:
    """Result of attempting to inspect a local binary's help output."""

    def __init__(
        self,
        status: str,
        spec: Optional[HelpSpec] = None,
        resolved_path: Optional[str] = None,
        used_subcmds: Optional[List[str]] = None,
        unknown_subcmd: Optional[str] = None,
        parent_subcommands: Optional[List[str]] = None,
        from_cache: bool = False,
        message: str = "",
    ) -> None:
        self.status = status  # "ok" | "builtin" | "blocked" | "missing" | "unverified" | "unknown_subcmd"
        self.spec = spec
        self.resolved_path = resolved_path
        self.used_subcmds = list(used_subcmds or [])
        self.unknown_subcmd = unknown_subcmd
        self.parent_subcommands = list(parent_subcommands or [])
        self.from_cache = from_cache
        self.message = message


def _probe_single_argv(binary_norm: str, resolved: str, argv: List[str], use_cache: bool) -> Tuple[HelpSpec, str, bool]:
    key = _cache_key(resolved, argv)
    if use_cache:
        cached = _load_cached(key)
        if cached is not None:
            return cached, "", True
    _, text = _run_probe(argv)
    spec = extract_help_spec(binary_norm, text, probe_argv=argv)
    if use_cache and spec.is_valid_spec():
        _save_cached(key, spec)
    return spec, text, False


def _git_parse_all_subcmds(text: str) -> List[str]:
    subs: List[str] = []
    in_section = False
    for line in text.splitlines():
        st = line.strip()
        if not st:
            continue
        if st.lower().startswith(("main porcelain", "ancillary commands", "low-level commands", "external commands", "command aliases")):
            in_section = True
            continue
        if in_section and line.startswith(("   ", "\t")):
            tok = st.split()[0]
            if tok and tok.replace("-", "").replace("_", "").isalnum():
                subs.append(tok)
    return subs


def probe_binary_help(
    binary: str,
    binary_norm: str,
    subcmds: Optional[List[str]] = None,
    module_mode: Optional[str] = None,
    use_cache: bool = True,
    probe_any: bool = False,
) -> ProbeResult:
    """Safely probe a local binary's help output for valid flags and subcommands."""
    if binary_norm in SHELL_BUILTINS:
        return ProbeResult(status="builtin", message=f"`{binary_norm}` is a shell builtin.")

    if binary_norm in NEVER_PROBE:
        return ProbeResult(status="blocked", message=f"`{binary_norm}` is never executed for help probing (dialect rules only).")

    if module_mode and module_mode.lower() not in SAFE_PYTHON_MODULES and not probe_any:
        return ProbeResult(
            status="blocked",
            message=f"Python module `{module_mode}` is outside safe probe allowlist (pass --probe-any to override).",
        )

    if binary_norm not in SAFE_PROBE_ALLOWLIST and not probe_any:
        return ProbeResult(
            status="blocked",
            message=f"`{binary_norm}` is outside safe probe allowlist (pass --probe-any to override).",
        )

    resolved = _resolve_binary(binary, binary_norm)
    if not resolved:
        return ProbeResult(status="missing", message=f"`{binary}` not found on local PATH.")

    cand_subs = [s for s in (subcmds or []) if s and not s.startswith("-")]
    attempts = _probe_attempts(resolved, binary_norm, cand_subs, module_mode)

    # Special case: `git <subcmd> -h` vs `git help -a`
    if binary_norm == "git" and cand_subs:
        sub_name = cand_subs[0]
        sub_argv = [resolved, sub_name, "-h"]
        sub_spec, sub_text, from_cache = _probe_single_argv(binary_norm, resolved, sub_argv, use_cache)
        if sub_spec.is_valid_spec() and not _looks_like_unknown_subcmd(sub_text):
            if sub_name in GIT_REV_SUBCMDS:
                # Merge `git diff -h` plus Git's shared revision-walk/log flags omitted by `-h`.
                diff_spec, _, _ = _probe_single_argv(binary_norm, resolved, [resolved, "diff", "-h"], use_cache)
                if diff_spec.is_valid_spec():
                    sub_spec = merge_specs(sub_spec, diff_spec)
                sub_spec.flags.update(GIT_IMPLICIT_REV_FLAGS)
                sub_spec.value_flags.update(GIT_IMPLICIT_VALUE_FLAGS)
            return ProbeResult(
                status="ok",
                spec=sub_spec,
                resolved_path=resolved,
                used_subcmds=[sub_name],
                from_cache=from_cache,
            )
        # Verify whether `cand_subs[0]` is actually an unknown git subcommand!
        all_argv = [resolved, "help", "-a"]
        all_spec, all_text, all_cached = _probe_single_argv(binary_norm, resolved, all_argv, use_cache)
        if all_text:
            parsed_git_subs = _git_parse_all_subcmds(all_text)
            all_spec.subcommands.update(parsed_git_subs)
        if _looks_like_unknown_subcmd(sub_text) or (all_spec.subcommands and cand_subs[0] not in all_spec.subcommands):
            if len(all_spec.subcommands) >= 10:
                return ProbeResult(
                    status="unknown_subcmd",
                    spec=all_spec,
                    resolved_path=resolved,
                    unknown_subcmd=cand_subs[0],
                    parent_subcommands=sorted(all_spec.subcommands),
                    from_cache=all_cached,
                    message=f"`{cand_subs[0]}` is not a recognized `git` subcommand.",
                )
        return ProbeResult(
            status="unverified",
            resolved_path=resolved,
            message=f"Could not extract reliable help flags for `git {cand_subs[0]}`.",
        )

    # Special case: `docker` and multi-level Cobra/CLI subcommands
    best_parent_spec: Optional[HelpSpec] = None
    best_parent_cache = False
    unknown_detected_for: Optional[str] = None
    for idx, argv in enumerate(attempts):
        # Track how many subcmds this attempt assumes
        if module_mode:
            used_count = len(argv) - 4  # [py, -m, mod, (sub), --help]
        elif binary_norm == "go":
            used_count = 1 if len(argv) == 3 and argv[1] == "help" else 0
        elif binary_norm in ("curl", "ffmpeg", "ssh", "scp", "sftp") or binary_norm in WINDOWS_HELP_FLAG_BINARIES:
            used_count = 0
        else:
            used_count = max(0, len(argv) - 2)
        used = cand_subs[:used_count]

        spec, raw_text, from_cache = _probe_single_argv(binary_norm, resolved, argv, use_cache)
        if raw_text and _looks_like_unknown_subcmd(raw_text):
            if used:
                unknown_detected_for = used[-1]
            continue

        # Handle `git help -a` top-level
        if binary_norm == "git" and "help" in argv and "-a" in argv and raw_text:
            spec.subcommands.update(_git_parse_all_subcmds(raw_text))

        # Check if parent probe returned a valid spec
        if spec.is_valid_spec():
            # If we probed a subcommand directly and it worked, merge parent global flags if parent exists
            if used_count > 0:
                parent_argv = [resolved, "-m", module_mode, "--help"] if module_mode else [resolved, "--help"]
                if binary_norm == "docker" and used_count >= 2:
                    p_spec, _, _ = _probe_single_argv(binary_norm, resolved, [resolved, used[0], "--help"], use_cache)
                    if p_spec.is_valid_spec():
                        spec = merge_specs(spec, p_spec)
                else:
                    p_spec, _, _ = _probe_single_argv(binary_norm, resolved, parent_argv, use_cache)
                    if p_spec.is_valid_spec():
                        # Only inherit global flags (don't pollute with unrelated top-level subcommands)
                        merged = merge_specs(spec, HelpSpec(binary=p_spec.binary, flags=p_spec.flags, flag_info=p_spec.flag_info, value_flags=p_spec.value_flags))
                        spec = merged
                return ProbeResult(
                    status="ok",
                    spec=spec,
                    resolved_path=resolved,
                    used_subcmds=used,
                    from_cache=from_cache,
                )
            best_parent_spec = spec
            best_parent_cache = from_cache
            break

    if best_parent_spec is not None:
        if unknown_detected_for and best_parent_spec.subcommands and unknown_detected_for not in best_parent_spec.subcommands:
            return ProbeResult(
                status="unknown_subcmd",
                spec=best_parent_spec,
                resolved_path=resolved,
                unknown_subcmd=unknown_detected_for,
                parent_subcommands=sorted(best_parent_spec.subcommands),
                from_cache=best_parent_cache,
                message=f"`{unknown_detected_for}` is not a recognized `{binary_norm}` subcommand.",
            )
        return ProbeResult(
            status="ok",
            spec=best_parent_spec,
            resolved_path=resolved,
            used_subcmds=[],
            from_cache=best_parent_cache,
        )

    return ProbeResult(
        status="unverified",
        resolved_path=resolved,
        message=f"Could not extract reliable help flags for `{binary_norm}`.",
    )
