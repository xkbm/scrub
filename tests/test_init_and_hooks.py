"""Tests for scrub init/uninstall and agent hook handlers (OpenCode, Claude Code, Cursor, Codex)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scrub.cli import main


class InitAndHooksTests(unittest.TestCase):
    def _run_hook(self, agent: str, payload: dict[str, object]) -> tuple[int, dict[str, object] | None]:
        proc = subprocess.run(
            [sys.executable, "-m", "scrub", "hook", agent],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            check=False,
        )
        out = proc.stdout.strip()
        return proc.returncode, (json.loads(out) if out else None)

    def test_claude_hook_blocks_sensitive_paths_commands_and_prompts(self) -> None:
        code, resp = self._run_hook(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": r"C:\repo\.env.production"},
            },
        )
        self.assertEqual(code, 0)
        self.assertIsNotNone(resp)
        self.assertEqual(resp["hookSpecificOutput"]["permissionDecision"], "deny")

        # .env.example should be allowed (no decision emitted)
        code_ex, resp_ex = self._run_hook(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "/repo/.env.example"},
            },
        )
        self.assertEqual(code_ex, 0)
        self.assertIsNone(resp_ex)

        # Bash reading .scrub-map.json should be denied
        code_bash, resp_bash = self._run_hook(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "cat .scrub-map.json"},
            },
        )
        self.assertEqual(code_bash, 0)
        self.assertEqual(resp_bash["hookSpecificOutput"]["permissionDecision"], "deny")

        # UserPromptSubmit with an API key should block without echoing the key
        secret = "sk_live_51N9x8y7z6w5v4u3t2s1r0q"
        code_prompt, resp_prompt = self._run_hook(
            "claude",
            {"hook_event_name": "UserPromptSubmit", "prompt": f"debug this key {secret}"},
        )
        self.assertEqual(code_prompt, 0)
        self.assertEqual(resp_prompt["decision"], "block")
        self.assertNotIn(secret, json.dumps(resp_prompt))

    def test_cursor_hook_blocks_read_tab_shell_and_prompt(self) -> None:
        _, r_read = self._run_hook(
            "cursor",
            {"hook_event_name": "beforeReadFile", "file_path": "/proj/.env"},
        )
        self.assertEqual(r_read["permission"], "deny")

        _, r_tab = self._run_hook(
            "cursor",
            {"hook_event_name": "beforeTabFileRead", "file_path": "/proj/server.key"},
        )
        self.assertEqual(r_tab["permission"], "deny")

        _, r_shell = self._run_hook(
            "cursor",
            {"hook_event_name": "beforeShellExecution", "command": "printenv"},
        )
        self.assertEqual(r_shell["permission"], "deny")

        _, r_prompt = self._run_hook(
            "cursor",
            {"hook_event_name": "beforeSubmitPrompt", "prompt": "ghp_1234567890abcdef1234567890abcdef1234"},
        )
        self.assertFalse(r_prompt["continue"])

    def test_codex_hook_blocks_bash_and_prompt(self) -> None:
        _, r_bash = self._run_hook(
            "codex",
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "head -n 20 .env.local"},
            },
        )
        self.assertEqual(r_bash["hookSpecificOutput"]["permissionDecision"], "deny")

        _, r_prompt = self._run_hook(
            "codex",
            {"hook_event_name": "UserPromptSubmit", "prompt": "AKIAIOSFODNN7EXAMPLE"},
        )
        self.assertEqual(r_prompt["decision"], "block")

    def test_init_and_uninstall_opencode_preserves_existing_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            opencode_json = root / "opencode.json"
            opencode_json.write_text(
                json.dumps(
                    {
                        "$schema": "https://opencode.ai/config.json",
                        "mcp": {"servers": {"other": {"type": "remote", "url": "https://example.com/mcp"}}},
                        "permissions": [{"action": "bash", "resource": "git status", "effect": "allow"}],
                    }
                ),
                encoding="utf-8",
            )

            self.assertEqual(main(["init", "--opencode", "--path", str(root)]), 0)
            # Idempotent second run
            self.assertEqual(main(["init", "--opencode", "--path", str(root)]), 0)

            data = json.loads(opencode_json.read_text(encoding="utf-8"))
            self.assertIn("other", data["mcp"]["servers"])
            self.assertIn("scrub", data["mcp"]["servers"])
            self.assertEqual(data["mcp"]["servers"]["scrub"]["type"], "local")
            self.assertFalse(data["mcp"]["servers"]["scrub"]["codemode"])
            self.assertEqual(data["permissions"][0]["resource"], "git status")

            plugin = root / ".opencode" / "plugins" / "scrub-guard" / "index.ts"
            self.assertTrue(plugin.is_file())
            plugin_src = plugin.read_text(encoding="utf-8")
            self.assertIn('@opencode/plugin"', plugin_src)
            self.assertIn('ctx.tool.hook("execute.before"', plugin_src)
            self.assertIn('ctx.tool.hook("execute.after"', plugin_src)
            self.assertIn(json.dumps(sys.executable), plugin_src)

            # Uninstall cleanly removes scrub while keeping user config
            self.assertEqual(main(["uninstall", "--opencode", "--path", str(root)]), 0)
            data_after = json.loads(opencode_json.read_text(encoding="utf-8"))
            self.assertIn("other", data_after["mcp"]["servers"])
            self.assertNotIn("scrub", data_after["mcp"]["servers"])
            self.assertEqual(len(data_after["permissions"]), 1)
            self.assertFalse(plugin.exists())
            self.assertFalse((root / ".opencode").exists())

    def test_init_and_uninstall_all_agents_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(main(["init", "--all", "--path", str(root)]), 0)
            self.assertTrue((root / "opencode.json").is_file())
            self.assertTrue((root / ".opencode" / "plugins" / "scrub-guard" / "index.ts").is_file())
            self.assertTrue((root / ".mcp.json").is_file())
            self.assertTrue((root / ".claude" / "settings.json").is_file())
            self.assertTrue((root / ".cursor" / "mcp.json").is_file())
            self.assertTrue((root / ".cursor" / "hooks.json").is_file())
            self.assertTrue((root / ".codex" / "hooks.json").is_file())

            self.assertEqual(main(["uninstall", "--all", "--path", str(root)]), 0)
            self.assertFalse((root / "opencode.json").exists())
            self.assertFalse((root / ".opencode").exists())
            self.assertFalse((root / ".mcp.json").exists())
            self.assertFalse((root / ".claude").exists())
            self.assertFalse((root / ".cursor").exists())
            self.assertFalse((root / ".codex").exists())



    def test_opencode_plugin_embeds_escaped_venv_python_on_windows(self) -> None:
        win_python = r"C:\Users\matteo\Proyecto\.venv\Scripts\python.exe"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with mock.patch("scrub.init.shutil.which", return_value=None), mock.patch(
                "scrub.init.sys.executable", win_python
            ):
                self.assertEqual(main(["init", "--opencode", "--path", str(root)]), 0)
            plugin = root / ".opencode" / "plugins" / "scrub-guard" / "index.ts"
            plugin_src = plugin.read_text(encoding="utf-8")
            self.assertIn(json.dumps(win_python), plugin_src)
            self.assertNotIn("__SCRUB_CANDIDATES__", plugin_src)


if __name__ == "__main__":
    unittest.main()
