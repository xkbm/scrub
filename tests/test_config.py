"""Tests for scrub.config and opaque placeholder mode."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scrub.config import (
    ConfigError,
    apply_overrides,
    build_scrub_config,
    load_settings,
    secure_overrides,
)
from scrub.engine import scrub_text


class ConfigTests(unittest.TestCase):
    def test_load_settings_merges_global_and_project_and_secure_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace = root / "proj"
            workspace.mkdir()
            global_cfg = root / "global.json"
            global_cfg.write_text(
                json.dumps(
                    {
                        "detection": {"strict": True},
                        "broker": {
                            "profiles": {
                                "tests": {
                                    "description": "Run tests",
                                    "command": ["python3", "-m", "unittest"],
                                    "secrets": ["API_KEY"],
                                }
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            proj_cfg = workspace / ".scrubconfig.json"
            proj_cfg.write_text(
                json.dumps({"detection": {"entropy": True}}),
                encoding="utf-8",
            )

            with mock.patch.dict(os.environ, {"SCRUB_CONFIG": str(global_cfg)}):
                merged = load_settings(workspace, include_project=True)
                self.assertTrue(merged["detection"]["strict"])
                self.assertTrue(merged["detection"]["entropy"])
                self.assertIn("tests", merged["broker"]["profiles"])

                secured = apply_overrides(merged, secure_overrides())
                self.assertEqual(secured["security"]["mode"], "strict")
                self.assertEqual(secured["security"]["sanitizer"], "broker")
                self.assertFalse(secured["security"]["allow_map"])
                self.assertFalse(secured["security"]["allow_restore_to_file"])
                self.assertEqual(secured["detection"]["placeholder_mode"], "indexed")

    def test_opaque_placeholder_mode_hides_indices_and_does_not_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = apply_overrides(
                load_settings(Path(tmp)),
                {"detection": {"placeholder_mode": "opaque"}},
            )
            cfg = build_scrub_config(settings)
            res = scrub_text("Contact alice@acme.com and bob@acme.com", cfg)
            self.assertNotIn("alice@acme.com", res.text)
            self.assertNotIn("bob@acme.com", res.text)
            self.assertIn("<EMAIL_REDACTED_", res.text)
            self.assertNotIn("<EMAIL_1>", res.text)

    def test_invalid_config_raises_config_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            (workspace / ".scrubconfig.json").write_text(
                json.dumps({"security": {"sanitizer": "invalid-mode"}}),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_settings(workspace, include_project=True)


if __name__ == "__main__":
    unittest.main()
