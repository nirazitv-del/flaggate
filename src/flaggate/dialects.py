"""Zero-exec OS/shell dialect traps and classic LLM flag hallucinations.

Runs instantaneously with zero subprocess calls and zero LLM tokens.
Catches cross-platform mismatches (Windows PowerShell 5.1 vs Bash, macOS BSD vs
GNU coreutils) plus high-frequency phantom flags that LLMs routinely invent.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import List, Optional

from .parser import ParsedCommand, is_flag_token


@dataclass
class DialectFinding:
    severity: str  # "error" | "warn" | "info"
    code: str
    token: str
    message: str
    suggestion: Optional[str] = None
    source: str = "dialect"


def _has_unix_flag(cmd: ParsedCommand) -> Optional[str]:
    for tok in cmd.tokens[cmd.arg_start_index :]:
        if tok == "--":
            break
        if is_flag_token(tok, cmd.binary_norm) and tok.startswith("-"):
            return tok
    return None


def _subcmd_str(cmd: ParsedCommand) -> str:
    parts: List[str] = []
    for tok in cmd.tokens[cmd.arg_start_index :]:
        if tok.startswith("-"):
            break
        parts.append(tok.lower())
        if len(parts) == 2:
            break
    return " ".join(parts)


# Curated high-signal phantom flags LLMs invent across popular CLIs.
# Every entry is verified as NOT a valid option on standard releases.
KNOWN_HALLUCINATIONS = [
    # (binary_norm, subcmd_prefix, bad_flag, suggestion, message)
    ("git", "clone", "--shallow", "--depth 1", "`git clone` has no `--shallow` flag."),
    ("git", "clone", "--no-history", "--depth 1", "`git clone` has no `--no-history` flag."),
    ("git", "commit", "--amend-message", "--amend -m", "`git commit` has no `--amend-message` flag."),
    ("git", "push", "--force-safe", "--force-with-lease", "`git push` has no `--force-safe` flag."),
    ("git", "push", "--upstream", "-u / --set-upstream", "`git push` uses `-u` or `--set-upstream`, not `--upstream`."),
    ("git", "log", "--compact", "--oneline", "`git log` has no `--compact` flag."),
    ("git", "branch", "--rename", "-m", "`git branch` uses `-m` / `-M` to rename branches."),
    ("git", "diff", "--files-only", "--name-only", "`git diff` uses `--name-only`, not `--files-only`."),
    ("git", "checkout", "--force-branch", "-B", "`git checkout` uses `-B <branch>` to reset/create a branch."),
    ("git", "status", "--compact", "-s / --short", "`git status` uses `-s` or `--short`, not `--compact`."),
    ("git", "stash", "--message", "push -m", "`git stash` uses `git stash push -m \"...\"`, not `--message`."),
    ("gh", "pr create", "--draft-mode", "--draft", "`gh pr create` uses `--draft`, not `--draft-mode`."),
    ("gh", "pr list", "--open", "--state open", "`gh pr list` uses `--state open`, not `--open`."),
    ("gh", "repo clone", "--shallow", "-- --depth 1", "`gh repo clone` passes git flags after `--` (e.g. `-- --depth 1`)."),
    ("docker", "run", "--auto-remove", "--rm", "`docker run` uses `--rm`, not `--auto-remove`."),
    ("docker", "run", "--background", "-d / --detach", "`docker run` uses `-d` / `--detach`, not `--background`."),
    ("docker", "run", "--port", "-p / --publish", "`docker run` uses `-p host:container` / `--publish`."),
    ("docker", "build", "--no-layers", "--no-cache", "`docker build` uses `--no-cache`, not `--no-layers`."),
    ("docker", "build", "--image", "-t / --tag", "`docker build` uses `-t` / `--tag`, not `--image`."),
    ("docker", "ps", "--running", "(default behavior)", "`docker ps` lists running containers by default (use `-a` for all)."),
    ("docker", "logs", "--tail-lines", "-n / --tail", "`docker logs` uses `--tail <n>` / `-n <n>`."),
    ("kubectl", "get", "--follow", "kubectl logs -f", "`--follow` is for `kubectl logs`, not `kubectl get` (use `--watch`)."),
    ("kubectl", "apply", "--file", "-f / --filename", "`kubectl apply` uses `-f` / `--filename`, not `--file`."),
    ("tar", "", "--extract-all", "-xf", "`tar` uses `-xf <archive>`, not `--extract-all`."),
    ("tar", "", "--decompress", "-z / -x", "`tar` uses `-z` (gzip) / `-x` (extract), not `--decompress`."),
    ("curl", "", "--follow", "-L / --location", "`curl` uses `-L` / `--location` to follow redirects."),
    ("curl", "", "--header-json", "-H \"Content-Type: application/json\"", "`curl` has no `--header-json` flag."),
    ("curl", "", "--quiet", "-s / --silent", "`curl` uses `-s` / `--silent`, not `--quiet`."),
    ("curl", "", "--output-file", "-o / --output", "`curl` uses `-o` / `--output`, not `--output-file`."),
    ("curl", "", "--method", "-X / --request", "`curl` uses `-X` / `--request`, not `--method`."),
    ("ssh", "", "--port", "-p", "`ssh` uses `-p <port>`, not `--port`."),
    ("ssh", "", "--identity", "-i", "`ssh` uses `-i <keyfile>`, not `--identity`."),
    ("scp", "", "--port", "-P", "`scp` uses uppercase `-P <port>` (not `-p` or `--port`)."),
    ("scp", "", "--recursive", "-r", "`scp` uses `-r`, not `--recursive`."),
    ("npm", "install", "--no-cache", "--prefer-online", "`npm install` has no `--no-cache` flag."),
    ("npm", "install", "--dev", "-D / --save-dev", "`npm install` uses `-D` / `--save-dev`, not `--dev`."),
    ("pip", "install", "--no-cache", "--no-cache-dir", "`pip install` uses `--no-cache-dir`, not `--no-cache`."),
    ("pip", "install", "--requirements", "-r / --requirement", "`pip install` uses `-r` / `--requirement` (singular)."),
    ("ffmpeg", "", "--output", "<output_file>", "`ffmpeg` takes the output path as a positional argument, not `--output`."),
    ("ffmpeg", "", "--input", "-i", "`ffmpeg` uses single-dash `-i <file>`, not `--input`."),
    ("ffmpeg", "", "--overwrite", "-y", "`ffmpeg` uses `-y` to overwrite without asking."),
    ("rsync", "", "--dryrun", "-n / --dry-run", "`rsync` uses `-n` / `--dry-run`, not `--dryrun`."),
]


def check_dialect(cmd: ParsedCommand, target_os: str) -> List[DialectFinding]:
    """Run zero-exec dialect and known-hallucination checks on a parsed command."""
    findings: List[DialectFinding] = []
    b = cmd.binary_norm
    raw_lower = cmd.binary.lower()
    args = cmd.tokens[cmd.arg_start_index :]
    sub = _subcmd_str(cmd)

    # 1. PowerShell 5.1 chain operator traps
    if target_os == "windows-ps":
        for op in cmd.chain_ops:
            if op in ("&&", "||"):
                findings.append(
                    DialectFinding(
                        severity="warn",
                        code="ps51-chain-op",
                        token=op,
                        message=f"`{op}` is invalid in Windows PowerShell 5.1 (only supported in PowerShell 7+).",
                        suggestion="; if ($?) { ... }" if op == "&&" else "; if (-not $?) { ... }",
                    )
                )

    # 2. Windows PowerShell aliases & Unix-only commands
    if target_os == "windows-ps":
        first_flag = _has_unix_flag(cmd)
        if raw_lower == "curl" and first_flag:
            findings.append(
                DialectFinding(
                    severity="error",
                    code="ps-curl-alias",
                    token="curl",
                    message="In Windows PowerShell 5.1, `curl` is an alias for `Invoke-WebRequest`, so Unix flags fail.",
                    suggestion=cmd.raw.replace("curl", "curl.exe", 1),
                )
            )
        elif raw_lower == "wget" and first_flag:
            findings.append(
                DialectFinding(
                    severity="error",
                    code="ps-wget-alias",
                    token="wget",
                    message="In Windows PowerShell 5.1, `wget` is an alias for `Invoke-WebRequest`, so GNU flags fail.",
                    suggestion="Invoke-WebRequest -Uri <url> -OutFile <path>",
                )
            )
        elif b == "rm" and any(t in ("-rf", "-fr", "-r", "-R", "-f", "--recursive", "--force") for t in args):
            findings.append(
                DialectFinding(
                    severity="error",
                    code="ps-rm-alias",
                    token=first_flag or "-rf",
                    message="In PowerShell, `rm` aliases `Remove-Item`, which rejects POSIX `-rf`/`-r`/`-f` flags.",
                    suggestion="Remove-Item -Recurse -Force <path>",
                )
            )
        elif b == "ls" and any(t in ("-la", "-al", "-l", "-a", "-lh", "-lha") for t in args):
            findings.append(
                DialectFinding(
                    severity="error",
                    code="ps-ls-alias",
                    token=first_flag or "-la",
                    message="In PowerShell, `ls` aliases `Get-ChildItem`, which rejects POSIX `-la`/`-l`/`-a` flags.",
                    suggestion="Get-ChildItem -Force",
                )
            )
        elif b == "cp" and any(t in ("-r", "-R", "-rf", "--recursive") for t in args):
            findings.append(
                DialectFinding(
                    severity="error",
                    code="ps-cp-alias",
                    token=first_flag or "-r",
                    message="In PowerShell, `cp` aliases `Copy-Item`, which rejects POSIX `-r` flags.",
                    suggestion="Copy-Item -Recurse <src> <dst>",
                )
            )
        elif b == "mv" and any(t in ("-f", "-v", "--force") for t in args):
            findings.append(
                DialectFinding(
                    severity="error",
                    code="ps-mv-alias",
                    token=first_flag or "-f",
                    message="In PowerShell, `mv` aliases `Move-Item`, which rejects POSIX `-f`/`-v` flags.",
                    suggestion="Move-Item -Force <src> <dst>",
                )
            )
        elif b == "mkdir" and any(t in ("-p", "--parents") for t in args):
            findings.append(
                DialectFinding(
                    severity="error",
                    code="ps-mkdir-flag",
                    token="-p",
                    message="In PowerShell, `mkdir` aliases `New-Item -ItemType Directory` and rejects `-p`.",
                    suggestion="New-Item -ItemType Directory -Force -Path <dir>",
                )
            )
        elif b == "grep":
            findings.append(
                DialectFinding(
                    severity="error",
                    code="ps-missing-grep",
                    token="grep",
                    message="`grep` is not built into Windows PowerShell.",
                    suggestion="Select-String -Pattern <pat> or findstr",
                )
            )
        elif b == "touch":
            findings.append(
                DialectFinding(
                    severity="error",
                    code="ps-missing-touch",
                    token="touch",
                    message="`touch` is not built into Windows PowerShell.",
                    suggestion="New-Item -ItemType File <path>",
                )
            )
        elif b == "export" and args and "=" in args[0]:
            key, val = args[0].split("=", 1)
            findings.append(
                DialectFinding(
                    severity="error",
                    code="ps-export-syntax",
                    token="export",
                    message="`export KEY=VAL` is Bash syntax, not valid in PowerShell.",
                    suggestion=f'$env:{key} = "{val}"',
                )
            )
        elif b == "head" and "-n" in args:
            findings.append(
                DialectFinding(
                    severity="error",
                    code="ps-missing-head",
                    token="head -n",
                    message="`head -n` is not built into Windows PowerShell.",
                    suggestion="Get-Content <file> -TotalCount <n>",
                )
            )
        elif b == "tail" and any(t in ("-n", "-f") for t in args):
            findings.append(
                DialectFinding(
                    severity="error",
                    code="ps-missing-tail",
                    token="tail",
                    message="`tail` is not built into Windows PowerShell.",
                    suggestion="Get-Content <file> -Tail <n> (-Wait to follow)",
                )
            )
        elif b == "which":
            findings.append(
                DialectFinding(
                    severity="warn",
                    code="ps-missing-which",
                    token="which",
                    message="`which` is not built into Windows PowerShell.",
                    suggestion="Get-Command <cmd> or where.exe <cmd>",
                )
            )
        elif b == "cat" and any(t in ("-n", "-A", "-e", "-v") for t in args):
            findings.append(
                DialectFinding(
                    severity="error",
                    code="ps-cat-alias",
                    token=first_flag or "-n",
                    message="In PowerShell, `cat` aliases `Get-Content`, which rejects POSIX flags.",
                    suggestion="Get-Content <file>",
                )
            )

    # 3. Windows cmd.exe traps
    if target_os == "windows-cmd":
        if b == "rm" and any(t.startswith("-") for t in args):
            findings.append(
                DialectFinding(
                    severity="error",
                    code="cmd-rm",
                    token="rm",
                    message="`rm` is not a built-in command in Windows cmd.exe.",
                    suggestion="rmdir /s /q <dir> or del /f /q <file>",
                )
            )
        elif b == "export" and args and "=" in args[0]:
            findings.append(
                DialectFinding(
                    severity="error",
                    code="cmd-export",
                    token="export",
                    message="`export` is Bash syntax; cmd.exe uses `set KEY=VAL`.",
                    suggestion=f"set {args[0]}",
                )
            )
        elif b == "grep":
            findings.append(
                DialectFinding(
                    severity="error",
                    code="cmd-grep",
                    token="grep",
                    message="`grep` is not built into Windows cmd.exe.",
                    suggestion="findstr",
                )
            )

    # 4. macOS BSD userland vs GNU coreutils traps
    if target_os == "macos":
        if b == "sed":
            for i, tok in enumerate(args):
                if tok == "-i":
                    nxt = args[i + 1] if i + 1 < len(args) else ""
                    if not (nxt == "" or (len(nxt) <= 5 and not nxt.startswith("s/") and "/" not in nxt)):
                        findings.append(
                            DialectFinding(
                                severity="error",
                                code="bsd-sed-i",
                                token="-i",
                                message="macOS BSD `sed -i` requires a backup extension argument (GNU syntax omits it).",
                                suggestion="sed -i '' 's/old/new/g' <file>",
                            )
                        )
                    elif nxt.startswith("s/") or re.match(r"^['\"]?s/", nxt):
                        findings.append(
                            DialectFinding(
                                severity="error",
                                code="bsd-sed-i",
                                token="-i",
                                message="macOS BSD `sed -i` consumes the next argument as a backup extension.",
                                suggestion="sed -i '' 's/old/new/g' <file>",
                            )
                        )
                    break
        elif b == "grep" and any(t == "-P" or (t.startswith("-") and not t.startswith("--") and "P" in t[1:]) for t in args):
            findings.append(
                DialectFinding(
                    severity="error",
                    code="bsd-grep-P",
                    token="-P",
                    message="macOS BSD `grep` does not support Perl regex `-P`.",
                    suggestion="grep -E, rg (ripgrep), or brew install grep (ggrep -P)",
                )
            )
        elif b == "date" and ("-d" in args or any(t.startswith("--date") for t in args)):
            findings.append(
                DialectFinding(
                    severity="error",
                    code="bsd-date-d",
                    token="-d" if "-d" in args else "--date",
                    message="macOS BSD `date` does not support GNU `-d` / `--date`.",
                    suggestion="date -v-1d or date -j -f <fmt> <str> (or gdate)",
                )
            )
        elif b == "xargs" and ("-r" in args or "--no-run-if-empty" in args):
            findings.append(
                DialectFinding(
                    severity="warn",
                    code="bsd-xargs-r",
                    token="-r",
                    message="Older macOS BSD `xargs` does not support GNU `-r` / `--no-run-if-empty` (note: modern macOS ignores empty input by default).",
                    suggestion="Remove -r or verify with `xargs --help`",
                )
            )
        elif b == "readlink" and "-f" in args:
            findings.append(
                DialectFinding(
                    severity="warn",
                    code="bsd-readlink-f",
                    token="-f",
                    message="Older macOS versions (<12.3) lack `readlink -f`.",
                    suggestion="python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' <path>",
                )
            )
        elif b == "head" and any(re.match(r"^-\d+$", t) for t in args):
            pass
        elif b == "head" and "-n" in args:
            ni = args.index("-n")
            if ni + 1 < len(args) and args[ni + 1].startswith("-"):
                findings.append(
                    DialectFinding(
                        severity="error",
                        code="bsd-head-negative",
                        token=f"-n {args[ni + 1]}",
                        message="macOS BSD `head -n` does not accept negative counts (GNU coreutils feature).",
                        suggestion="sed '$d' <file> or ghead -n -1",
                    )
                )

    # 5. Cross-platform classic phantom flag traps (high precision, zero false positives)
    effective_bin = b
    effective_sub = sub
    if cmd.module_mode:
        effective_bin = cmd.module_mode.lower()
        effective_sub = _subcmd_str(cmd)

    arg_names = [t.split("=", 1)[0] for t in args if t != "--" and t.startswith("-")]
    for h_bin, h_sub, h_flag, h_fix, h_msg in KNOWN_HALLUCINATIONS:
        if effective_bin != h_bin:
            continue
        if h_sub and not effective_sub.startswith(h_sub):
            continue
        # Special case: `scp -p` vs `-P` is tricky because `scp -p` IS valid (preserves times),
        # so we only flag `--port`, not `-p`.
        if h_flag in arg_names:
            findings.append(
                DialectFinding(
                    severity="error",
                    code="known-hallucination",
                    token=h_flag,
                    message=h_msg,
                    suggestion=h_fix,
                )
            )

    return findings
