"""Contract checks against a real OpenCode install.

These run when the `opencode` CLI is on PATH (the `opencode-compat` CI job
installs `@opencode/cli@latest`). They catch schema/CLI breaks early, e.g. a
renamed `permissions` field or a config directory that is no longer honoured.
A real model cannot run in CI, so runtime agent behaviour still needs a manual
smoke test per OpenCode release.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

SCHEMA_URL = "https://opencode.ai/config.json"


def _opencode() -> str:
    exe = shutil.which("opencode")
    if not exe:
        raise unittest.SkipTest("opencode CLI not installed")
    return exe


def _run(args: list[str], env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, env=env, cwd=cwd, capture_output=True, text=True, timeout=180)


def _oc(args: list[str], env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess[str]:
    # --standalone keeps the check on the isolated config instead of the
    # user's background service.
    return _run([_opencode(), "--standalone", *args], env, cwd)


class OpenCodeCompatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.config_dir = root / "opencode"
        cls.project = root / "project"
        cls.project.mkdir()
        cls.env = dict(os.environ, OPENCODE_CONFIG_DIR=str(cls.config_dir))
        # A config dir inside the repo must not leak into the real install.
        result = _run([sys.executable, "-m", "scrub", "init"], cls.env, cls.project)
        assert result.returncode == 0, result.stderr
        cls.config = json.loads((cls.config_dir / "opencode.json").read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_config_dir_is_honoured(self) -> None:
        result = _run([_opencode(), "debug", "paths"], self.env, self.project)
        self.assertEqual(result.returncode, 0, result.stderr)
        config_line = next(line for line in result.stdout.splitlines() if line.strip().startswith("config"))
        self.assertIn(str(self.config_dir).lower(), config_line.lower())

    def test_cli_loads_config_and_plugin(self) -> None:
        result = _oc(["debug", "agents"], self.env, self.project)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("build", result.stdout)

    def test_generated_config_matches_live_schema(self) -> None:
        try:
            import jsonschema
        except ModuleNotFoundError:
            self.skipTest("jsonschema not installed")
        request = urllib.request.Request(SCHEMA_URL, headers={"User-Agent": "scrub-ci"})
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                schema = json.load(response)
        except OSError as exc:
            self.skipTest(f"cannot fetch {SCHEMA_URL}: {exc}")
        jsonschema.validate(self.config, schema)


if __name__ == "__main__":
    unittest.main()
