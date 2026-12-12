"""Tests for scrub init/uninstall and the generated OpenCode plugin."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scrub.cli import _save_profile, main


class InitTests(unittest.TestCase):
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

            # --opencode is still accepted for compatibility.
            self.assertEqual(main(["init", "--opencode", "--path", str(root)]), 0)
            # Idempotent second run
            self.assertEqual(main(["init", "--path", str(root)]), 0)

            data = json.loads(opencode_json.read_text(encoding="utf-8"))
            self.assertIn("other", data["mcp"]["servers"])
            self.assertIn("scrub", data["mcp"]["servers"])
            self.assertEqual(data["mcp"]["servers"]["scrub"]["type"], "local")
            self.assertFalse(data["mcp"]["servers"]["scrub"]["codemode"])
            # Absolute command: OpenCode may not inherit the shell PATH.
            self.assertTrue(Path(data["mcp"]["servers"]["scrub"]["command"][0]).is_absolute())
            self.assertEqual(data["permissions"][0]["resource"], "git status")
            rules = [(r["action"], r["resource"], r["effect"]) for r in data["permissions"]]
            self.assertIn(("read", "*.env", "deny"), rules)
            self.assertIn(("edit", "*.env", "deny"), rules)
            self.assertIn(("read", "*/vault.json", "deny"), rules)
            # Allows must come after the deny they soften (last match wins).
            self.assertLess(
                rules.index(("read", "*.env.*", "deny")),
                rules.index(("read", "*.env.example", "allow")),
            )

            plugin = root / ".opencode" / "plugins" / "scrub-guard" / "index.ts"
            self.assertTrue(plugin.is_file())
            plugin_src = plugin.read_text(encoding="utf-8")
            self.assertIn('@opencode/plugin"', plugin_src)
            self.assertIn('ctx.tool.hook("execute.before"', plugin_src)
            self.assertIn('ctx.tool.hook("execute.after"', plugin_src)
            self.assertIn(json.dumps(sys.executable), plugin_src)
            self.assertIn(json.dumps(str(root.resolve())), plugin_src)
            self.assertIn("cwd: WORKSPACE_ROOT", plugin_src)
            self.assertIn("ctx.location.directory", plugin_src)
            self.assertIn("function scrubValue", plugin_src)
            self.assertIn("looksLikeScrubMap", plugin_src)
            self.assertIn("output withheld", plugin_src)
            self.assertNotIn('["bash", "shell", "read", "grep"]', plugin_src)

            # Uninstall cleanly removes scrub while keeping user config
            self.assertEqual(main(["uninstall", "--path", str(root)]), 0)
            data_after = json.loads(opencode_json.read_text(encoding="utf-8"))
            self.assertIn("other", data_after["mcp"]["servers"])
            self.assertNotIn("scrub", data_after["mcp"]["servers"])
            self.assertEqual(len(data_after["permissions"]), 1)
            self.assertFalse(plugin.exists())
            self.assertFalse((root / ".opencode").exists())

    def test_setup_requires_an_interactive_terminal(self) -> None:
        with mock.patch("scrub.cli.sys.stdin") as fake_stdin:
            fake_stdin.isatty.return_value = False
            self.assertEqual(main(["setup"]), 2)

    def test_setup_profile_is_written_to_global_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "config.json"
            with mock.patch.dict(os.environ, {"SCRUB_CONFIG": str(config)}):
                _save_profile(["API_KEY", "DB_URL"], "npm run dev")
            data = json.loads(config.read_text(encoding="utf-8"))
            profile = data["broker"]["profiles"]["dev"]
            self.assertEqual(profile["command"], ["npm", "run", "dev"])
            self.assertEqual(profile["secrets"], ["API_KEY", "DB_URL"])

    def test_init_only_touches_opencode_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(main(["init", "--path", str(root)]), 0)
            self.assertTrue((root / "opencode.json").is_file())
            self.assertTrue((root / ".opencode" / "plugins" / "scrub-guard" / "index.ts").is_file())
            for other in (".mcp.json", ".claude", ".cursor", ".codex"):
                self.assertFalse((root / other).exists())

    def test_uninstall_removes_config_when_only_scrub_was_configured(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(main(["init", "--path", str(root)]), 0)
            self.assertEqual(main(["uninstall", "--path", str(root)]), 0)
            self.assertFalse((root / "opencode.json").exists())
            self.assertFalse((root / ".opencode").exists())

    def test_opencode_plugin_embeds_escaped_venv_python_on_windows(self) -> None:
        win_python = r"C:\Users\demo\Proyecto\.venv\Scripts\python.exe"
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


    def test_global_install_and_uninstall_by_default_and_project_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            global_opencode = base / "global_opencode"
            global_scrub_cfg = base / "global_scrub" / "config.json"
            project_dir = base / "my_project"
            project_dir.mkdir()

            with mock.patch.dict(
                os.environ,
                {
                    "OPENCODE_CONFIG_DIR": str(global_opencode),
                    "SCRUB_CONFIG": str(global_scrub_cfg),
                },
            ):
                # Default (no --project / --path) installs globally
                self.assertEqual(main(["init"]), 0)
                self.assertTrue((global_opencode / "opencode.json").is_file())
                global_plugin = global_opencode / "plugins" / "scrub-guard" / "index.ts"
                self.assertTrue(global_plugin.is_file())
                plugin_src = global_plugin.read_text(encoding="utf-8")
                self.assertIn("const SCRUB_ROOT: string | null = null", plugin_src)
                self.assertIn("cwd: WORKSPACE_ROOT", plugin_src)
                self.assertIn("ctx.location.directory", plugin_src)
                self.assertFalse((project_dir / "opencode.json").exists())

                # Global --secure updates global scrub config and sets broker sanitizer
                self.assertEqual(main(["init", "--secure"]), 0)
                cfg_data = json.loads(global_scrub_cfg.read_text(encoding="utf-8"))
                self.assertEqual(cfg_data["security"]["sanitizer"], "broker")
                self.assertIn('const SANITIZER = "broker"', global_plugin.read_text(encoding="utf-8"))

                # Global uninstall removes global OpenCode integration
                self.assertEqual(main(["uninstall"]), 0)
                self.assertFalse((global_opencode / "opencode.json").exists())
                self.assertFalse(global_plugin.exists())

                # --project installs in current working directory only
                old_cwd = os.getcwd()
                try:
                    os.chdir(project_dir)
                    self.assertEqual(main(["init", "--project"]), 0)
                    self.assertTrue((project_dir / "opencode.json").is_file())
                    self.assertTrue((project_dir / ".opencode" / "plugins" / "scrub-guard" / "index.ts").is_file())
                    self.assertFalse((global_opencode / "opencode.json").exists())
                    self.assertEqual(main(["uninstall", "--project"]), 0)
                    self.assertFalse((project_dir / "opencode.json").exists())
                finally:
                    os.chdir(old_cwd)


if __name__ == "__main__":
    unittest.main()
