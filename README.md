# FlagGate

**Catch LLM-hallucinated CLI flags, fake subcommands, and OS shell traps offline — in 0 LLM tokens.**

[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-34d399)](#)
[![LLM Tokens](https://img.shields.io/badge/LLM_tokens-0-38bdf8)](#)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow)](LICENSE)
[![Live Demo](https://img.shields.io/badge/demo-live-a78bfa)](https://nirazitv-del.github.io/flaggate/)

Package checkers catch hallucinated `npm`/`pip` names (slopsquatting). **FlagGate** catches the mistake coding agents and free-tier LLMs make *far more often*: **invented CLI flags, wrong subcommands, and cross-OS dialect bugs** — verified directly against the **exact binary installed on your machine** (`--help` / `-h` / `/?`).

Works with **any LLM** (Claude Code, Cursor, Codex, ChatGPT, Gemini, DeepSeek, Ollama). Zero API keys. Zero runtime dependencies.

> **[Try the interactive browser sandbox →](https://nirazitv-del.github.io/flaggate/)**

---

## Real Terminal Output (Windows / Python 3.12 / Git 2.56)

```text
$ python bin/flaggate.py pipe examples/sample-llm-reply.md

L7 [FAIL] git clone --shallow https://github.com/example/my-app.git  (103ms, ok)
  - [ERROR] --shallow: `git clone` has no `--shallow` flag.
    fix -> --depth 1
L10 [FAIL] git log --compact -n 5  (180ms, ok)
  - [ERROR] --compact: `git log` has no `--compact` flag.
    fix -> --oneline
L13 [PASS] git status -s  (84ms, ok)
L16 [FAIL] curl -sSL https://api.example.com/health  (0ms)
  - [ERROR] curl: In Windows PowerShell 5.1, `curl` is an alias for `Invoke-WebRequest`, so Unix flags fail.
    fix -> curl.exe -sSL https://api.example.com/health
L19 [FAIL] tar --extract-all release.tar.gz  (47ms, ok)
  - [ERROR] --extract-all: `tar` uses `-xf <archive>`, not `--extract-all`.
    fix -> -xf
L22 [FAIL] ssh --port 2222 deploy@staging.example.com  (58ms, ok)
  - [ERROR] --port: `ssh` uses `-p <port>`, not `--port`.
    fix -> -p
L28 [FAIL] docker run --auto-remove --port 8080:80 nginx:alpine  (245ms, ok)
  - [ERROR] --auto-remove: `docker run` uses `--rm`, not `--auto-remove`.
    fix -> --rm
  - [ERROR] --port: `docker run` uses `-p host:container` / `--publish`.
    fix -> -p / --publish
L34 [FAIL] python -m pip install --no-cache -r requirements.txt  (ok)
  - [ERROR] --no-cache: `pip install` uses `--no-cache-dir`, not `--no-cache`.
    fix -> --no-cache-dir

FlagGate: 7 fail, 0 warn, 1 pass (0 LLM tokens used) | est. ~8,348 tokens saved vs raw --help
```

Plus live Windows/Unix dialect and typo verification:

```text
$ python bin/flaggate.py check "git comit -m hi"
[FAIL] git comit -m hi
  - [ERROR] comit: `comit` is not a valid `git` subcommand on this machine.
    fix -> commit

$ python bin/flaggate.py check "robocopy src dst /MIR /FAKEFLAG"
[FAIL] robocopy src dst /MIR /FAKEFLAG
  - [ERROR] /FAKEFLAG: `/FAKEFLAG` is not supported by your local `robocopy`.

$ python bin/flaggate.py check --target macos "sed -i 's/foo/bar/g' app.js"
[FAIL] sed -i 's/foo/bar/g' app.js
  - [ERROR] -i: macOS BSD `sed -i` requires a backup extension argument (GNU syntax omits it).
    fix -> sed -i '' 's/old/new/g' <file>
```

---

## Why This Saves So Many Tokens

Instead of letting an agent run `<cmd> --help` and dump thousands of tokens into context, FlagGate filters flags locally and returns ~20–30 tokens:

```text
$ python bin/flaggate.py flags git clone -q depth
--depth <val>  — create a shallow clone of that depth
--no-depth  — Negate --depth

[2/2 flags shown | est. ~758 tokens saved vs raw --help (~778 tok)]
```

| Local Binary Probe | Raw Help Dump (est. ~4 chars/tok) | FlagGate Output | Reduction |
| :--- | ---: | ---: | ---: |
| `curl.exe --help all` | ~4,500 tok | ~28 tok | ~99% |
| `robocopy /?` | ~2,620 tok | ~24 tok | ~99% |
| `git log` (`-h` + `diff -h`) | ~1,830 tok | ~22 tok | ~99% |
| `git clone -h` (filtered) | ~778 tok | ~20 tok | ~97% |

*All numbers measured locally; token counts use the standard `len(text) / 4` estimate. On `git clone --depth 1`, cold probe took 85ms and the cached repeat took 29ms.*

---

## Quick Start (Zero Install or `pip`)

**Run directly (no install, no venv, no dependencies):**

```bash
git clone https://github.com/nirazitv-del/flaggate.git
cd flaggate
python bin/flaggate.py demo
```

**Or install as a CLI (`flaggate` command):**

```bash
pip install .
# or with pipx / uv
pipx install .
```

**Interactive browser demo:** Try the [live GitHub Pages sandbox](https://nirazitv-del.github.io/flaggate/) or open [`docs/index.html`](docs/index.html) directly in any browser.

---

## Commands

| Command | What it does |
| :--- | :--- |
| `flaggate check "<cmd>"` | Verify one command (or chained `&&` / `\|` commands) against local binaries + OS dialect rules. |
| `flaggate pipe [file]` | Scan Markdown, LLM replies, or shell scripts (stdin or file) for hallucinated flags. |
| `flaggate flags <bin> [subcmd] -q <word>` | Return only matching valid flags (~97% fewer tokens than raw `--help`). |
| `flaggate hook --mode claude\|cursor\|exit2` | PreToolUse hook that blocks hallucinated commands and returns a 1-line fix hint. |
| `flaggate mcp` | Zero-dependency JSON-RPC 2.0 stdio MCP server (`verify_command`, `get_valid_flags`, `scan_markdown`). |
| `flaggate demo` | Run the built-in hallucination showcase offline. |
| `flaggate cache clear` | Clear cached local `--help` specs. |

Common flags (pass **before** the command string on `check`):
- `--target auto|windows-ps|windows-cmd|macos|linux` — catch cross-OS dialect bugs from any machine.
- `--format text|compact|json|markdown` — pipe into CI, PR comments, or agent loops.
- `--no-cache` — force fresh `--help` probes.
- `--quiet-pass` — only display failing/warning/skipped commands.
- `--probe-any` — opt-in to probing custom CLIs outside the built-in safe allowlist.

---

## Agent & Hook Integrations

### Claude Code PreToolUse Hook (`.claude/settings.json`)

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "flaggate hook --mode claude"
          }
        ]
      }
    ]
  }
}
```

### Cursor Hook (`.cursor/hooks.json`)

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "flaggate hook --mode cursor"
      }
    ]
  }
}
```

### MCP Server (Claude Code, Cursor, Codex, Zed, VS Code)

```json
{
  "mcpServers": {
    "flaggate": {
      "command": "flaggate",
      "args": ["mcp"]
    }
  }
}
```

Exposes three ultra-compact tools:
1. `verify_command(command, target_os?)`
2. `get_valid_flags(binary, subcommand?, query?, limit?)`
3. `scan_markdown(text, target_os?)`

---

## Security & Safety Guarantees

FlagGate is built to be safe on untrusted LLM output:
- **Never executes the command** being checked — only read-only help probes.
- **`shell=False` always** — zero shell injection surface.
- **Explicit allowlist + deny-list** — refuses shell builtins and destructive binaries (`rm`, `dd`, `mkfs`, `format`, `shutdown`, `powershell`, `bash`, etc.). Unknown binaries require opt-in `--probe-any`.
- **Offline, non-interactive env vars** — `PAGER=cat`, `GIT_PAGER=cat`, `NO_COLOR=1`, `CI=1`, `npm_config_update_notifier=false`, `GH_NO_UPDATE_NOTIFIER=1`, `PIP_DISABLE_PIP_VERSION_CHECK=1`, 3s hard timeout.
- **Low false positives over loud guesses** — stops parsing runtime flags after script/container targets (`python app.py --custom`, `docker run nginx ls -la`, `ssh host cmd --opt`), handles `--` option terminators, bundled short flags (`-sSL`, `-xzf`, `-p8080`), Git `[no-]` pairs, Git's hidden revision/diff flags, `bsdtar` multi-flag headers, and Windows `/?` tools (`robocopy`, `findstr`).

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## License

[MIT](LICENSE)
