"""Tests for scrub init/uninstall and the generated OpenCode plugin."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scrub.cli import main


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
            self.assertEqual(data["permissions"][0]["resource"], "git status")

            plugin = root / ".opencode" / "plugins" / "scrub-guard" / "index.ts"
            self.assertTrue(plugin.is_file())
            plugin_src = plugin.read_text(encoding="utf-8")
            self.assertIn('@opencode/plugin"', plugin_src)
            self.assertIn('ctx.tool.hook("execute.before"', plugin_src)
            self.assertIn('ctx.tool.hook("execute.after"', plugin_src)
            self.assertIn(json.dumps(sys.executable), plugin_src)
            self.assertIn(json.dumps(str(root)), plugin_src)
            self.assertIn("cwd: SCRUB_ROOT", plugin_src)
            self.assertIn("function scrubValue", plugin_src)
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


if __name__ == "__main__":
    unittest.main()
