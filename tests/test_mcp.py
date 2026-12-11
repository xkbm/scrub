"""Tests for the zero-dependency MCP stdio server."""

import io
import json
import tempfile
import unittest
from pathlib import Path

from scrub.mcp import serve_stdio


class TestMCPServer(unittest.TestCase):
    def test_mcp_initialize_list_and_roundtrip_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            map_path = str(Path(tmp) / "map.json")
            sample_file = Path(tmp) / "sample.env"
            sample_file.write_text("STRIPE=sk_live_" "51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz\n", encoding="utf-8")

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

            code = serve_stdio(stdin=stdin_buf, stdout=stdout_buf)
            self.assertEqual(code, 0)

            responses = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
            self.assertEqual(len(responses), 5)
            self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "scrub")

            tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
            self.assertEqual(tool_names, {"scrub_text", "scrub_file", "restore_text"})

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


if __name__ == "__main__":
    unittest.main()
