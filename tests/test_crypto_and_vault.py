"""Tests for scrub.crypto and scrub.vault."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scrub.crypto import VaultAuthError, decrypt_bytes, decrypt_json, encrypt_bytes, encrypt_json
from scrub.vault import Vault, VaultError, ensure_outside_workspace, parse_dotenv


class CryptoAndVaultTests(unittest.TestCase):
    def test_encrypt_decrypt_bytes_and_tamper_detection(self) -> None:
        secret = b"top-secret-payload-\xc3\xa9"
        blob = encrypt_bytes(secret, "correct-horse-battery", n=1024, r=8, p=1)
        self.assertEqual(decrypt_bytes(blob, "correct-horse-battery"), secret)

        with self.assertRaises(VaultAuthError):
            decrypt_bytes(blob, "wrong-passphrase")

        tampered = dict(blob)
        tampered["ciphertext"] = "AA==" + tampered["ciphertext"][4:]
        with self.assertRaises(VaultAuthError):
            decrypt_bytes(tampered, "correct-horse-battery")

        bad_header = dict(blob)
        bad_header["version"] = 99
        with self.assertRaises(VaultAuthError):
            decrypt_bytes(bad_header, "correct-horse-battery")

        with self.assertRaises(ValueError):
            encrypt_bytes(b"abc", "", n=1024)

        with self.assertRaises(ValueError):
            encrypt_bytes(b"abc", "pw", n=1000)  # not a power of two

    def test_encrypt_decrypt_json_roundtrip(self) -> None:
        payload = {"version": 1, "secrets": {"STRIPE_KEY": "sk_live_abc123"}}
        blob = encrypt_json(payload, "pw-123", n=1024)
        self.assertEqual(decrypt_json(blob, "pw-123"), payload)

    def test_vault_lifecycle_rotate_and_import_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace = root / "workspace"
            workspace.mkdir()
            outside = root / "private" / "vault.json"

            with self.assertRaises(VaultError):
                ensure_outside_workspace(workspace / "vault.json", workspace)
            ensure_outside_workspace(outside, workspace)

            vault = Vault.create(outside, "pass-1", scrypt_n=1024)
            vault.set("API_KEY", "sk_live_secret_value_12345")
            vault.set("DB_URL", "postgres://user:pass@localhost/db")
            self.assertEqual(vault.names, ["API_KEY", "DB_URL"])

            with self.assertRaises(VaultError):
                vault.set("bad-name", "value")
            with self.assertRaises(VaultError):
                vault.set("EMPTY_VAL", "")

            reloaded = Vault.load(outside, "pass-1", scrypt_n=1024)
            self.assertEqual(reloaded.get("API_KEY"), "sk_live_secret_value_12345")
            self.assertTrue(reloaded.remove("DB_URL"))
            self.assertFalse(reloaded.remove("MISSING"))

            reloaded.rotate("pass-2")
            with self.assertRaises(VaultAuthError):
                Vault.load(outside, "pass-1", scrypt_n=1024)
            rotated = Vault.load(outside, "pass-2", scrypt_n=1024)
            self.assertEqual(rotated.get("API_KEY"), "sk_live_secret_value_12345")

            env_file = workspace / ".env"
            env_file.write_text(
                '# comment\nexport OPENAI_API_KEY="sk-proj-xyz"\nLOCAL_PORT=\'8080\'\ninvalid line\n',
                encoding="utf-8",
            )
            example_file = workspace / ".env.example"
            imported = rotated.import_env(env_file, to_example=example_file)
            self.assertEqual(imported, ["LOCAL_PORT", "OPENAI_API_KEY"])
            self.assertEqual(rotated.get("OPENAI_API_KEY"), "sk-proj-xyz")
            self.assertEqual(rotated.get("LOCAL_PORT"), "8080")
            example_text = example_file.read_text(encoding="utf-8")
            self.assertIn("OPENAI_API_KEY=<OPENAI_API_KEY>", example_text)
            self.assertNotIn("sk-proj-xyz", example_text)
            self.assertEqual(parse_dotenv(env_file)["OPENAI_API_KEY"], "sk-proj-xyz")


if __name__ == "__main__":
    unittest.main()
