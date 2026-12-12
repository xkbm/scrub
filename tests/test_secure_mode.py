"""End-to-end tests for --secure mode (init, MCP, and fail-closed broker behavior)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from scrub import mcp
from scrub.broker import BrokerError, broker_address, broker_request, serve_broker
from scrub.cli import main
from scrub.config import load_settings
from scrub.vault import Vault


class SecureModeTests(unittest.TestCase):
    def test_init_secure_generates_broker_guard_and_hides_restore_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace = root / "workspace"
            workspace.mkdir()
            global_cfg = root / "global.json"
            vault_path = root / "private" / "vault.json"

            with mock.patch.dict(
                os.environ,
                {
                    "SCRUB_CONFIG": str(global_cfg),
                    "SCRUB_VAULT": str(vault_path),
                    "SCRUB_WORKSPACE": str(workspace),
                },
            ):
                self.assertEqual(main(["init", "--secure", "--path", str(workspace)]), 0)

                cfg = json.loads((workspace / ".scrubconfig.json").read_text(encoding="utf-8"))
                self.assertEqual(cfg["security"]["sanitizer"], "broker")
                self.assertEqual(cfg["security"]["mode"], "strict")
                self.assertFalse(cfg["security"]["allow_map"])
                self.assertFalse(cfg["security"]["allow_restore_to_file"])

                plugin_src = (
                    workspace / ".opencode" / "plugins" / "scrub-guard" / "index.ts"
                ).read_text(encoding="utf-8")
                self.assertIn('const SANITIZER = "broker"', plugin_src)
                self.assertIn('"sanitize"', plugin_src)

                tools_resp = mcp.handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
                self.assertNotIn("restore_text", tool_names)
                self.assertNotIn("restore_to_file", tool_names)
                self.assertIn("scrub_profiles", tool_names)
                self.assertIn("scrub_run", tool_names)

                # Fail closed when broker is not running
                fail_resp = mcp.handle_rpc_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "scrub_text", "arguments": {"text": "hello"}},
                    }
                )
                self.assertTrue(fail_resp["result"]["isError"])
                self.assertIn("broker is not running", fail_resp["result"]["content"][0]["text"])

    def test_mcp_scrub_file_preserves_config_strict_and_runs_broker_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace = root / "workspace"
            workspace.mkdir()
            global_cfg = root / "global.json"
            vault_path = root / "private" / "vault.json"

            # First verify scrub_file preserves detection.strict=true when strict is omitted
            (workspace / ".scrubconfig.json").write_text(
                json.dumps({"detection": {"strict": True}}),
                encoding="utf-8",
            )
            (workspace / "app.log").write_text("listen 127.0.0.1\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"SCRUB_WORKSPACE": str(workspace)}):
                res = mcp.handle_rpc_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {"name": "scrub_file", "arguments": {"path": "app.log"}},
                    }
                )
                payload = json.loads(res["result"]["content"][0]["text"])
                self.assertNotIn("127.0.0.1", payload["sanitized_text"])

            # Now test broker-backed scrub_profiles and scrub_run via MCP
            vault = Vault.create(vault_path, "pw-secure-long-enough", scrypt_n=1024)
            vault.set("DEPLOY_KEY", "super_secret_deploy_key_xyz")
            global_cfg.write_text(
                json.dumps(
                    {
                        "vault": {"path": str(vault_path), "scrypt_n": 1024},
                        "broker": {
                            "profiles": {
                                "deploy_check": {
                                    "description": "Check deploy env",
                                    "command": [
                                        sys.executable,
                                        "-c",
                                        "import os; print('KEY=' + os.environ['DEPLOY_KEY'])",
                                    ],
                                    "secrets": ["DEPLOY_KEY"],
                                }
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ,
                {
                    "SCRUB_CONFIG": str(global_cfg),
                    "SCRUB_VAULT": str(vault_path),
                    "SCRUB_WORKSPACE": str(workspace),
                },
            ):
                main(["init", "--secure", "--path", str(workspace)])
                settings = load_settings(workspace, include_project=True)
                addr = broker_address(workspace)
                stop_event = threading.Event()
                t = threading.Thread(
                    target=serve_broker,
                    args=(settings, vault, workspace),
                    kwargs={"address": addr, "stop_event": stop_event},
                    daemon=True,
                )
                t.start()
                try:
                    for _ in range(40):
                        try:
                            broker_request(addr, {"op": "ping"}, timeout=2)
                            break
                        except BrokerError:
                            time.sleep(0.05)

                    profiles_resp = mcp.handle_rpc_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 11,
                            "method": "tools/call",
                            "params": {"name": "scrub_profiles", "arguments": {}},
                        }
                    )
                    prof_data = json.loads(profiles_resp["result"]["content"][0]["text"])
                    self.assertTrue(prof_data["broker_running"])
                    self.assertEqual(prof_data["profiles"][0]["name"], "deploy_check")

                    run_resp = mcp.handle_rpc_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 12,
                            "method": "tools/call",
                            "params": {"name": "scrub_run", "arguments": {"profile": "deploy_check"}},
                        }
                    )
                    run_data = json.loads(run_resp["result"]["content"][0]["text"])
                    self.assertEqual(run_data["exit_code"], 0)
                    self.assertNotIn("super_secret_deploy_key_xyz", run_data["stdout"])
                    self.assertIn("<VAULT_SECRET_", run_data["stdout"])
                finally:
                    try:
                        broker_request(addr, {"op": "stop"}, timeout=2)
                    except BrokerError:
                        pass
                    t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
