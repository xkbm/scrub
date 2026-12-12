"""Tests for the zero-dependency MCP stdio server."""

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scrub.mcp import serve_stdio


class TestMCPServer(unittest.TestCase):
    def test_mcp_initialize_list_and_roundtrip_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            map_path = str(Path(tmp) / ".scrub-map.json")
            sample_file = Path(tmp) / "sample.env"
            sample_file.write_text("STRIPE=sk_live_" "51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz\n", encoding="utf-8")

            global_config = Path(tmp) / "global.json"
            global_config.write_text(
                json.dumps({"security": {"allow_restore_text": True, "allow_restore_to_file": True}}),
                encoding="utf-8",
            )

            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "scrub_text",
                        "arguments": {
                            "text": "token=ghp_1234567890abcdef1234567890abcdef1234 ip=10.5.5.5",
                            "map_path": map_path,
                        },
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "scrub_file",
                        "arguments": {
                            "path": str(sample_file),
                            "map_path": map_path,
                        },
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "restore_text",
                        "arguments": {
                            "text": "Use <API_KEY_1> and <API_KEY_2> on <IP_1>",
                            "map_path": map_path,
                        },
                    },
                },
            ]
            stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
            stdout_buf = io.StringIO()

            with patch.dict(
                os.environ,
                {"SCRUB_WORKSPACE": tmp, "SCRUB_CONFIG": str(global_config), "SCRUB_MCP_ALLOW_RESTORE_TEXT": "1"},
                clear=False,
            ):
                code = serve_stdio(stdin=stdin_buf, stdout=stdout_buf)
            self.assertEqual(code, 0)

            responses = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
            self.assertEqual(len(responses), 5)
            self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "scrub")

            tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
            self.assertEqual(
                tool_names,
                {"scrub_text", "scrub_file", "restore_text", "restore_to_file", "scrub_profiles", "scrub_run"},
            )

            scrub_payload = json.loads(responses[2]["result"]["content"][0]["text"])
            self.assertEqual(scrub_payload["total_redactions"], 2)
            self.assertNotIn("ghp_1234567890abcdef1234567890abcdef1234", scrub_payload["sanitized_text"])

            file_payload = json.loads(responses[3]["result"]["content"][0]["text"])
            self.assertEqual(file_payload["total_redactions"], 1)
            self.assertIn("<API_KEY_2>", file_payload["sanitized_text"])

            restored_text = responses[4]["result"]["content"][0]["text"]
            self.assertEqual(
                restored_text,
                "Use ghp_1234567890abcdef1234567890abcdef1234 and sk_live_" "51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz on 10.5.5.5",
            )

    def test_restore_to_file_never_leaks_secrets_to_mcp_response(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            map_path = str(Path(tmp) / ".scrub-map.json")
            source_env = Path(tmp) / ".env"
            target_env = Path(tmp) / "out" / ".env.fixed"
            api_secret = "sk_live_" "51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz"
            db_secret = "postgres://admin:super_secret_pw@db.internal:5432/prod"
            source_env.write_text(f"API_KEY={api_secret}\nDATABASE_URL={db_secret}\n", encoding="utf-8")
            global_config = Path(tmp) / "global.json"
            global_config.write_text(
                json.dumps({"security": {"allow_restore_to_file": True}}),
                encoding="utf-8",
            )

            requests = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "scrub_file",
                        "arguments": {"path": str(source_env), "map_path": map_path},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "restore_to_file",
                        "arguments": {
                            "text": "API_KEY=<API_KEY_1>\nDATABASE_URL=<DB_URL_1>\nPOOL_SIZE=10\n",
                            "target_path": str(target_env),
                            "map_path": map_path,
                        },
                    },
                },
            ]
            stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
            stdout_buf = io.StringIO()

            with patch.dict(os.environ, {"SCRUB_WORKSPACE": tmp, "SCRUB_CONFIG": str(global_config)}, clear=False):
                code = serve_stdio(stdin=stdin_buf, stdout=stdout_buf)
            self.assertEqual(code, 0)

            responses = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
            self.assertEqual(len(responses), 2)

            # Verify neither MCP response exposes the real secrets to the model context.
            raw_responses = stdout_buf.getvalue()
            self.assertNotIn(api_secret, raw_responses)
            self.assertNotIn(db_secret, raw_responses)
            self.assertNotIn("super_secret_pw", raw_responses)

            restore_payload = json.loads(responses[1]["result"]["content"][0]["text"])
            self.assertEqual(restore_payload["status"], "written")
            self.assertEqual(restore_payload["placeholders_restored"], 2)
            self.assertEqual(restore_payload["target_path"], str(target_env.resolve()))

            # Verify the file on disk has the exact restored secrets.
            self.assertEqual(
                target_env.read_text(encoding="utf-8"),
                f"API_KEY={api_secret}\nDATABASE_URL={db_secret}\nPOOL_SIZE=10\n",
            )


    def test_restore_text_disabled_and_paths_confined_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            inside_map = str(Path(tmp) / ".scrub-map.json")
            outside_map = str(Path(outside) / "map.json")
            outside_target = str(Path(outside) / "out.env")
            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "restore_text",
                        "arguments": {"text": "<EMAIL_1>", "map_path": inside_map},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "restore_to_file",
                        "arguments": {
                            "text": "<EMAIL_1>",
                            "target_path": outside_target,
                            "map_path": inside_map,
                        },
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "scrub_text",
                        "arguments": {"text": "email=alice@acme.com", "map_path": outside_map},
                    },
                },
            ]
            stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
            stdout_buf = io.StringIO()
            with patch.dict(
                os.environ,
                {
                    "SCRUB_WORKSPACE": tmp,
                    "SCRUB_CONFIG": str(Path(tmp) / "defaults.json"),
                    "SCRUB_MCP_ALLOW_RESTORE_TEXT": "",
                },
                clear=False,
            ):
                code = serve_stdio(stdin=stdin_buf, stdout=stdout_buf)
            self.assertEqual(code, 0)

            responses = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
            self.assertEqual(len(responses), 4)

            tool_names = {t["name"] for t in responses[0]["result"]["tools"]}
            self.assertNotIn("restore_text", tool_names)
            self.assertNotIn("restore_to_file", tool_names)
            self.assertEqual(
                tool_names,
                {"scrub_text", "scrub_file", "scrub_profiles", "scrub_run"},
            )

            disabled = responses[1]["result"]
            self.assertTrue(disabled["isError"])
            self.assertIn("disabled by default", disabled["content"][0]["text"])

            outside_target_error = responses[2]["result"]
            self.assertTrue(outside_target_error["isError"])
            self.assertIn("disabled in this project", outside_target_error["content"][0]["text"])

            outside_map_error = responses[3]["result"]
            self.assertTrue(outside_map_error["isError"])
            self.assertIn("must be inside the workspace", outside_map_error["content"][0]["text"])


    def test_map_path_must_use_the_guard_protected_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            requests = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "scrub_text",
                        "arguments": {
                            "text": "token=ghp_1234567890abcdef1234567890abcdef1234",
                            "map_path": str(Path(tmp) / "custom-name.json"),
                        },
                    },
                }
            ]
            stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
            stdout_buf = io.StringIO()
            with patch.dict(
                os.environ,
                {"SCRUB_WORKSPACE": tmp, "SCRUB_CONFIG": str(Path(tmp) / "defaults.json")},
                clear=False,
            ):
                code = serve_stdio(stdin=stdin_buf, stdout=stdout_buf)
            self.assertEqual(code, 0)
            response = json.loads(stdout_buf.getvalue().splitlines()[0])
            self.assertTrue(response["result"]["isError"])
            self.assertIn("must be named .scrub-map.json", response["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
