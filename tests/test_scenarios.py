"""End-to-end scenario tests across formats, edge cases, and subprocess environments."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scrub.engine import ScrubConfig, load_map, restore_text, save_map, scrub_text


class TestScenarios(unittest.TestCase):
    def test_json_and_yaml_logs_with_boolean_and_null_non_secrets(self) -> None:
        payload = (
            '{"event":"login","user":"ana@acme.dev","ip":"172.16.4.9",'
            '"auth":"Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sig12345",'
            '"password":null,"token":false}\n'
            "db_url: mongodb+srv://svc:Pass#99@cluster0.internal/prod\n"
            "debug_token: null\n"
        )
        res = scrub_text(payload)
        self.assertIn("<EMAIL_1>", res.text)
        self.assertIn("<IP_1>", res.text)
        self.assertIn("<JWT_1>", res.text)
        self.assertIn("<DB_URL_1>", res.text)
        self.assertIn('"password":null', res.text)
        self.assertIn('"token":false', res.text)
        self.assertIn("debug_token: null", res.text)
        self.assertEqual(restore_text(res.text, res.mapping), payload)

    def test_cross_platform_crlf_and_mixed_windows_posix_paths(self) -> None:
        win_and_unix = (
            "Traceback (most recent call last):\r\n"
            '  File "C:\\Users\\Carlos\\AppData\\Local\\app.py", line 12\r\n'
            "  File \"/home/deploy/services/worker.py\", line 88\r\n"
            "  File \"/Users/maria/code/main.py\", line 4\r\n"
            "Owner: carlos@empresa.es\r\n"
        )
        res = scrub_text(win_and_unix)
        self.assertIn("<HOME_1>\\AppData\\Local\\app.py", res.text)
        self.assertIn("<HOME_2>/services/worker.py", res.text)
        self.assertIn("<HOME_3>/code/main.py", res.text)
        self.assertIn("<EMAIL_1>", res.text)
        self.assertEqual(restore_text(res.text, res.mapping), win_and_unix)

    def test_cross_file_consistency_and_utf8_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            map_path = Path(tmp) / ".scrub-map.json"
            env_text = "DATABASE_URL=amqp://guest:clave_ñ_123@mq.prod.local:5672/vhost\n"
            log_text = "INFO Conexión fallida en amqp://guest:clave_ñ_123@mq.prod.local:5672/vhost 🚀\n"

            r1 = scrub_text(env_text)
            save_map(map_path, r1.mapping)

            loaded = load_map(map_path)
            r2 = scrub_text(log_text, ScrubConfig(existing_map=loaded))
            save_map(map_path, r2.mapping)

            self.assertIn("<DB_URL_1>", r1.text)
            self.assertIn("<DB_URL_1>", r2.text)
            self.assertIn("🚀", r2.text)
            self.assertEqual(restore_text(r2.text, load_map(map_path)), log_text)

    def test_subprocess_cli_pipe_check_and_mcp_stdio(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            clean_file = tmp_path / "clean.py"
            clean_file.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

            secret_file = tmp_path / ".env"
            secret_file.write_text(
                "GITLAB_TOKEN=glpat-AbCdEfGhIjKlMnOpQrSt12\n",
                encoding="utf-8",
            )
            map_file = tmp_path / ".scrub-map.json"
            out_file = tmp_path / "restored.env"

            # 1) --check on clean file -> exit 0
            clean_proc = subprocess.run(
                [sys.executable, "-m", "scrub", "--check", str(clean_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(clean_proc.returncode, 0, clean_proc.stderr)

            # 2) --check on directory containing .env -> exit 1
            dirty_proc = subprocess.run(
                [sys.executable, "-m", "scrub", "--check", str(tmp_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dirty_proc.returncode, 1)

            # 3) Real stdio MCP subprocess blind roundtrip (scrub_file -> restore_to_file)
            global_config = tmp_path / "global.json"
            global_config.write_text(
                json.dumps({"security": {"allow_restore_to_file": True}}),
                encoding="utf-8",
            )
            mcp_requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "scrub_file",
                        "arguments": {"path": str(secret_file), "map_path": str(map_file)},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "restore_to_file",
                        "arguments": {
                            "text": "GITLAB_TOKEN=<API_KEY_1>\nENV=prod\n",
                            "target_path": str(out_file),
                            "map_path": str(map_file),
                        },
                    },
                },
            ]
            mcp_proc = subprocess.run(
                [sys.executable, "-m", "scrub", "mcp"],
                input="\n".join(json.dumps(r) for r in mcp_requests) + "\n",
                capture_output=True,
                text=True,
                check=False,
                env={**os.environ, "SCRUB_WORKSPACE": str(tmp_path), "SCRUB_CONFIG": str(global_config)},
            )
            self.assertEqual(mcp_proc.returncode, 0, mcp_proc.stderr)
            self.assertNotIn("glpat-AbCdEfGhIjKlMnOpQrSt12", mcp_proc.stdout)
            self.assertEqual(
                out_file.read_text(encoding="utf-8"),
                "GITLAB_TOKEN=glpat-AbCdEfGhIjKlMnOpQrSt12\nENV=prod\n",
            )


if __name__ == "__main__":
    unittest.main()
