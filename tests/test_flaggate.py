"""Unit and live-binary integration tests for FlagGate (zero external deps)."""

from __future__ import annotations

import json
import pathlib
import shutil
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from flaggate.dialects import check_dialect  # noqa: E402
from flaggate.flag_extractor import extract_help_spec  # noqa: E402
from flaggate.hook import run_hook  # noqa: E402
from flaggate.markdown_scan import extract_shell_commands  # noqa: E402
from flaggate.matcher import best_flag_match, suggest_flags  # noqa: E402
from flaggate.mcp_server import handle_rpc_message  # noqa: E402
from flaggate.parser import extract_flag_tokens, parse_commands, tokenize  # noqa: E402
from flaggate.verifier import verify_command, verify_markdown  # noqa: E402


class TestParser(unittest.TestCase):
    def test_tokenize_windows_path_and_quotes(self) -> None:
        toks = tokenize(r'git commit -m "fix bug: handle C:\Users\a b" --amend')
        self.assertEqual(toks, ["git", "commit", "-m", r"fix bug: handle C:\Users\a b", "--amend"])

    def test_split_chains_and_ignore_inside_quotes(self) -> None:
        cmds = parse_commands('echo "a && b" && git status -s | head -n 5')
        self.assertEqual(len(cmds), 3)
        self.assertEqual(cmds[0].binary_norm, "echo")
        self.assertEqual(cmds[0].chain_ops, ["&&"])
        self.assertEqual(cmds[1].binary_norm, "git")
        self.assertEqual(cmds[2].binary_norm, "head")

    def test_wrappers_and_env_vars(self) -> None:
        cmds = parse_commands("FOO=bar sudo -u root git status -s")
        self.assertEqual(len(cmds), 1)
        self.assertEqual(cmds[0].env_vars, ["FOO=bar"])
        self.assertEqual(cmds[0].wrappers, ["sudo"])
        self.assertEqual(cmds[0].binary_norm, "git")

    def test_python_module_mode(self) -> None:
        cmds = parse_commands("python -m pip install --no-cache -r req.txt")
        self.assertEqual(cmds[0].module_mode, "pip")
        self.assertEqual(cmds[0].tokens[cmds[0].arg_start_index :], ["install", "--no-cache", "-r", "req.txt"])

    def test_end_of_options_terminator_and_negative_numbers(self) -> None:
        flags = extract_flag_tokens(["-n", "-5", "--depth=1", "--", "--not-a-flag"])
        names = [f.name for f in flags]
        self.assertEqual(names, ["-n", "--depth"])

    def test_windows_slash_flags_only_for_windows_binaries(self) -> None:
        win_flags = extract_flag_tokens(["src", "dst", "/MIR", "/LEV:2"], binary_norm="robocopy")
        self.assertEqual([f.name for f in win_flags], ["/MIR", "/LEV"])
        unix_flags = extract_flag_tokens(["/usr/local/bin/app"], binary_norm="git")
        self.assertEqual(unix_flags, [])


class TestDialects(unittest.TestCase):
    def test_powershell_aliases_and_chain_op(self) -> None:
        cmds = parse_commands("curl -sSL https://example.com && rm -rf build")
        f1 = check_dialect(cmds[0], "windows-ps")
        f2 = check_dialect(cmds[1], "windows-ps")
        self.assertTrue(any(f.code == "ps-curl-alias" for f in f1))
        self.assertTrue(any(f.code == "ps51-chain-op" for f in f1))
        self.assertTrue(any(f.code == "ps-rm-alias" for f in f2))

    def test_macos_bsd_traps(self) -> None:
        sed_cmd = parse_commands("sed -i 's/a/b/g' file.txt")[0]
        self.assertTrue(any(f.code == "bsd-sed-i" for f in check_dialect(sed_cmd, "macos")))
        sed_ok = parse_commands("sed -i '' 's/a/b/g' file.txt")[0]
        self.assertFalse(any(f.code == "bsd-sed-i" for f in check_dialect(sed_ok, "macos")))

        grep_cmd = parse_commands("grep -P '\\d+' file.txt")[0]
        self.assertTrue(any(f.code == "bsd-grep-P" for f in check_dialect(grep_cmd, "macos")))

        date_cmd = parse_commands("date -d yesterday")[0]
        self.assertTrue(any(f.code == "bsd-date-d" for f in check_dialect(date_cmd, "macos")))

    def test_windows_cmd_traps(self) -> None:
        cmd = parse_commands("export NODE_ENV=prod")[0]
        self.assertTrue(any(f.code == "cmd-export" for f in check_dialect(cmd, "windows-cmd")))

    def test_cross_os_verify_mode(self) -> None:
        v = verify_command("sed -i 's/foo/bar/' app.js", target_os="macos")[0]
        self.assertEqual(v.status, "fail")
        self.assertTrue(any(i.code == "bsd-sed-i" for i in v.issues))


class TestFlagExtractorAndMatcher(unittest.TestCase):
    def test_git_no_bracket_expansion(self) -> None:
        sample = """usage: git clone [<options>] [--] <repo>

    -l, --[no-]local      to clone from a local repository
    --depth <depth>       create a shallow clone of that depth
"""
        spec = extract_help_spec("git", sample)
        self.assertIn("-l", spec.flags)
        self.assertIn("--local", spec.flags)
        self.assertIn("--no-local", spec.flags)
        self.assertIn("--depth", spec.flags)
        self.assertIn("--depth", spec.value_flags)

    def test_bsdtar_multi_option_and_comma_list(self) -> None:
        sample = """tar.exe(bsdtar): manipulate archive files
First option must be a mode specifier:
  -c Create  -r Add/Replace  -t List  -u Update  -x Extract
  -f <filename>  Location of archive
  -z, -j, -J, --lzma  Compress archive with gzip/bzip2/xz/lzma
"""
        spec = extract_help_spec("tar", sample)
        for flag in ("-c", "-r", "-t", "-u", "-x", "-f", "-z", "-j", "-J", "--lzma"):
            self.assertIn(flag, spec.flags, f"Missing {flag}")

    def test_openssh_usage_cluster(self) -> None:
        sample = "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-p port] [-i identity_file] destination"
        spec = extract_help_spec("ssh", sample)
        for flag in ("-4", "-6", "-A", "-N", "-T", "-p", "-i"):
            self.assertIn(flag, spec.flags)
        self.assertIn("-p", spec.value_flags)

    def test_windows_robocopy_deep_indent(self) -> None:
        sample = """
                 /E :: copy subdirectories, including Empty ones.
               /MIR :: MIRror a directory tree.
             /LEV:n :: only copy the top n LEVels.
              /MOVE :: MOVE files AND dirs.
"""
        spec = extract_help_spec("robocopy", sample)
        self.assertTrue(spec.uses_windows_slash)
        for flag in ("/E", "/MIR", "/LEV", "/MOVE"):
            self.assertIn(flag, spec.flags)

    def test_ffmpeg_single_dash_long(self) -> None:
        sample = """
    -hide_banner     do not show banner
    -loglevel level  set logging level
    -i url           input file url
    -y               overwrite output files
    -c:v codec       video codec
"""
        spec = extract_help_spec("ffmpeg", sample)
        self.assertTrue(spec.uses_single_dash_long)
        for flag in ("-hide_banner", "-loglevel", "-c:v"):
            self.assertIn(flag, spec.flags)

    def test_fuzzy_matcher_and_case_swap(self) -> None:
        self.assertEqual(best_flag_match("--shallow", ["--depth", "--bare", "--quiet"]), "--depth")
        self.assertEqual(best_flag_match("-p", ["-P", "-r", "-q"]), "-P")
        sugs = suggest_flags("--draf", ["--draft", "--dry-run", "--label"])
        self.assertEqual(sugs[0], "--draft")


class TestMarkdownScanner(unittest.TestCase):
    def test_console_skips_output_lines(self) -> None:
        md = """
```console
$ git status -s
M README.md
?? notes.txt
$ git clone --shallow https://example.com/r.git
```

```python
print("not a shell command")
```

```bash
curl -sSL \\
  https://example.com/api
```
"""
        found = extract_shell_commands(md)
        cmds = [c.command for c in found]
        self.assertEqual(
            cmds,
            [
                "git status -s",
                "git clone --shallow https://example.com/r.git",
                "curl -sSL https://example.com/api",
            ],
        )


class TestHookAndMCP(unittest.TestCase):
    def test_claude_hook_blocks_hallucination(self) -> None:
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git clone --shallow https://example.com/a.git"}})
        code, out = run_hook(payload, mode="claude", target_os="linux")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("--depth 1", data["hookSpecificOutput"]["permissionDecisionReason"])

    def test_cursor_hook_blocks_and_exit2_mode(self) -> None:
        payload = json.dumps({"command": "docker run --auto-remove nginx"})
        code, out = run_hook(payload, mode="cursor", target_os="linux")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["permission"], "deny")

        code2, msg2 = run_hook(payload, mode="exit2", target_os="linux")
        self.assertEqual(code2, 2)
        self.assertIn("--rm", msg2)

    def test_hook_handles_empty_and_valid(self) -> None:
        self.assertEqual(run_hook("", mode="claude"), (0, ""))
        self.assertEqual(run_hook('{"command": "echo hello"}', mode="claude"), (0, ""))

    def test_hook_handles_utf8_bom_from_powershell(self) -> None:
        payload = '\ufeff{"tool_name":"Bash","tool_input":{"command":"git clone --shallow https://example.com/a.git"}}'
        code, out = run_hook(payload, mode="claude", target_os="linux")
        self.assertEqual(code, 0)
        self.assertIn("deny", out)

    def test_mcp_protocol_lifecycle(self) -> None:
        init = handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "flaggate")
        self.assertIsNone(handle_rpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        tools = handle_rpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in tools["result"]["tools"]]
        self.assertEqual(names, ["verify_command", "get_valid_flags", "scan_markdown"])
        call = handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "verify_command", "arguments": {"command": "ssh --port 22 host", "target_os": "linux"}},
            }
        )
        self.assertTrue(call["result"]["isError"])
        self.assertIn("-p", call["result"]["content"][0]["text"])
        bad = handle_rpc_message({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "nope", "arguments": {}}})
        self.assertIn("error", bad)


class TestLiveBinaries(unittest.TestCase):
    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_live_git_valid_and_invalid(self) -> None:
        ok = verify_command("git log --oneline -n 5 --graph")[0]
        self.assertEqual(ok.status, "pass")
        self.assertGreater(ok.est_tokens_saved, 100)

        bad_flag = verify_command("git clone --shallow https://example.com/r.git")[0]
        self.assertEqual(bad_flag.status, "fail")
        self.assertTrue(any(i.token == "--shallow" for i in bad_flag.issues))

        bad_sub = verify_command("git comit -m hi")[0]
        self.assertEqual(bad_sub.status, "fail")
        self.assertTrue(any(i.code == "unknown-subcommand" for i in bad_sub.issues))

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_live_mcp_get_valid_flags_saves_tokens(self) -> None:
        resp = handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "get_valid_flags", "arguments": {"binary": "git", "subcommand": "clone", "query": "depth"}},
            }
        )
        text = resp["result"]["content"][0]["text"]
        self.assertIn("--depth", text)
        self.assertIn("tokens saved", text)

    @unittest.skipUnless(shutil.which("curl.exe") or shutil.which("curl"), "curl not installed")
    def test_live_curl_valid_and_fake(self) -> None:
        bin_name = "curl.exe" if shutil.which("curl.exe") else "curl"
        ok = verify_command(f"{bin_name} -sSL https://example.com")[0]
        self.assertEqual(ok.status, "pass")
        bad = verify_command(f"{bin_name} --bogus-xyz https://example.com")[0]
        self.assertEqual(bad.status, "fail")

    @unittest.skipUnless(shutil.which("tar.exe") or shutil.which("tar"), "tar not installed")
    def test_live_tar_valid_and_fake(self) -> None:
        bin_name = "tar.exe" if shutil.which("tar.exe") else "tar"
        ok = verify_command(f"{bin_name} -xzf archive.tar.gz")[0]
        self.assertEqual(ok.status, "pass")
        bad = verify_command(f"{bin_name} --totally-fake archive.tar.gz")[0]
        self.assertEqual(bad.status, "fail")

    @unittest.skipUnless(shutil.which("robocopy"), "robocopy not installed")
    def test_live_robocopy(self) -> None:
        ok = verify_command("robocopy src dst /MIR /E")[0]
        self.assertEqual(ok.status, "pass")
        bad = verify_command("robocopy src dst /MIR /FAKEFLAG")[0]
        self.assertEqual(bad.status, "fail")

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_live_markdown_scan_sample(self) -> None:
        text = (ROOT / "examples" / "sample-llm-reply.md").read_text(encoding="utf-8")
        verdicts = verify_markdown(text)
        self.assertGreaterEqual(sum(1 for v in verdicts if v.status == "fail"), 5)
        self.assertTrue(any(v.command == "git status -s" and v.status == "pass" for v in verdicts))


if __name__ == "__main__":
    unittest.main()
