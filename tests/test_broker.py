"""Tests for scrub.broker (vault redaction, profile execution, and IPC server)."""

from __future__ import annotations

import base64
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path

from scrub.broker import (
    BrokerError,
    broker_request,
    handle_request,
    run_profile,
    scrub_with_vault,
    serve_broker,
)
from scrub.config import apply_overrides, load_settings, secure_overrides
from scrub.vault import Vault


class BrokerTests(unittest.TestCase):
    def _make_vault_and_settings(self, root: Path) -> tuple[Vault, dict[str, object], Path]:
        workspace = root / "workspace"
        workspace.mkdir()
        vault_path = root / "private" / "vault.json"
        vault = Vault.create(vault_path, "broker-pass-123", scrypt_n=1024)
        vault.set("API_TOKEN", "tok_live_987654321_abc")
        vault.set("SHORT_PIN", "42!")

        settings = apply_overrides(load_settings(workspace), secure_overrides())
        settings["broker"]["profiles"] = {
            "echo_secret": {
                "description": "Echo injected secret in multiple encodings",
                "command": [
                    sys.executable,
                    "-c",
                    (
                        "import os, base64, sys; "
                        "tok = os.environ['API_TOKEN']; "
                        "print('RAW=' + tok); "
                        "print('B64=' + base64.b64encode(tok.encode()).decode()); "
                        "sys.stderr.write('ERR=' + tok + '\\n')"
                    ),
                ],
                "secrets": ["API_TOKEN", "SHORT_PIN"],
                "allow_extra_args": True,
                "args_pattern": r"^[A-Za-z0-9_-]+$",
            },
            "fixed_only": {
                "description": "No extra args",
                "command": [sys.executable, "-c", "print('ok')"],
                "secrets": [],
                "allow_extra_args": False,
            },
        }
        return vault, settings, workspace

    def test_scrub_with_vault_redacts_variants_without_exposing_entry_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault, settings, _ = self._make_vault_and_settings(Path(tmp))
            secret = "tok_live_987654321_abc"
            b64 = base64.b64encode(secret.encode()).decode()
            url_enc = urllib.parse.quote(secret, safe="")
            hex_enc = secret.encode().hex()
            text = f"raw={secret} b64={b64} url={url_enc} hex={hex_enc} pin=42!"
            out = scrub_with_vault(text, vault, settings)
            self.assertNotIn(secret, out["text"])
            self.assertNotIn(b64, out["text"])
            self.assertNotIn(url_enc, out["text"])
            self.assertNotIn(hex_enc, out["text"])
            self.assertNotIn("42!", out["text"])
            self.assertNotIn("API_TOKEN", out["text"])
            self.assertIn("<VAULT_SECRET_", out["text"])
            self.assertGreaterEqual(out["redactions"], 5)

    def test_run_profile_injects_secrets_redacts_output_and_validates_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault, settings, workspace = self._make_vault_and_settings(Path(tmp))
            res = run_profile("echo_secret", ["safe-arg_1"], vault, settings, workspace)
            self.assertTrue(res["ok"])
            self.assertEqual(res["exit_code"], 0)
            self.assertNotIn("tok_live_987654321_abc", res["stdout"])
            self.assertNotIn("tok_live_987654321_abc", res["stderr"])
            self.assertIn("<VAULT_SECRET_", res["stdout"])
            self.assertIn("<VAULT_SECRET_", res["stderr"])
            self.assertIn("warning", res)

            with self.assertRaises(BrokerError):
                run_profile("echo_secret", ["bad;rm -rf /"], vault, settings, workspace)
            with self.assertRaises(BrokerError):
                run_profile("fixed_only", ["extra"], vault, settings, workspace)

    def test_handle_request_rejects_unknown_op_and_serves_ipc_until_stop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault, settings, workspace = self._make_vault_and_settings(root)
            bad = handle_request({"op": "get_secret"}, vault, settings, workspace)
            self.assertFalse(bad["ok"])

            addr = str(root / "broker.sock") if sys.platform != "win32" else r"\\.\pipe\scrub-test-" + str(time.time_ns())
            stop_event = threading.Event()
            thread = threading.Thread(
                target=serve_broker,
                args=(settings, vault, workspace),
                kwargs={"address": addr, "stop_event": stop_event},
                daemon=True,
            )
            thread.start()

            # Wait briefly for listener to bind
            ping_resp = None
            for _ in range(40):
                try:
                    ping_resp = broker_request(addr, {"op": "ping"}, timeout=2)
                    break
                except BrokerError:
                    time.sleep(0.05)
            self.assertIsNotNone(ping_resp)
            self.assertTrue(ping_resp["ok"])
            self.assertIn("echo_secret", ping_resp["profiles"])

            scrub_resp = broker_request(addr, {"op": "scrub", "text": "leak tok_live_987654321_abc"}, timeout=5)
            self.assertTrue(scrub_resp["ok"])
            self.assertNotIn("tok_live_987654321_abc", scrub_resp["text"])

            run_resp = broker_request(addr, {"op": "run", "profile": "echo_secret", "args": []}, timeout=10)
            self.assertTrue(run_resp["ok"])
            self.assertNotIn("tok_live_987654321_abc", run_resp["stdout"])

            stop_resp = broker_request(addr, {"op": "stop"}, timeout=2)
            self.assertTrue(stop_resp["ok"])
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()
