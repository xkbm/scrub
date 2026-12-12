"""Tests for scrub.crypto and scrub.vault."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scrub.crypto import VaultAuthError, decrypt_bytes, decrypt_json, encrypt_bytes, encrypt_json
from scrub.vault import Vault, VaultError, ensure_outside_workspace, parse_dotenv


class CryptoAndVaultTests(unittest.TestCase):
    def test_encrypt_decrypt_bytes_and_tamper_detection(self) -> None:
        secret = b"top-secret-payload-\xc3\xa9"
        blob = encrypt_bytes(secret, "correct-horse-battery", n=1024, r=8, p=1)
        self.assertEqual(blob["version"], 2)
        self.assertEqual(blob["alg"], "AES-256-GCM")
        self.assertEqual(decrypt_bytes(blob, "correct-horse-battery"), secret)

        bad_n = dict(blob)
        bad_n["n"] = 2048
        with self.assertRaises(VaultAuthError):
            decrypt_bytes(bad_n, "correct-horse-battery")

        bad_alg = dict(blob)
        bad_alg["alg"] = "AES-128-GCM"
        with self.assertRaises(VaultAuthError):
            decrypt_bytes(bad_alg, "correct-horse-battery")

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

            vault = Vault.create(outside, "pass-1-long-enough", scrypt_n=1024)
            vault.set("API_KEY", "sk_live_secret_value_12345")
            vault.set("DB_URL", "postgres://user:pass@localhost/db")
            self.assertEqual(vault.names, ["API_KEY", "DB_URL"])

            with self.assertRaises(VaultError):
                vault.set("bad-name", "value")
            with self.assertRaises(VaultError):
                vault.set("EMPTY_VAL", "")

            reloaded = Vault.load(outside, "pass-1-long-enough", scrypt_n=1024)
            self.assertEqual(reloaded.get("API_KEY"), "sk_live_secret_value_12345")
            self.assertTrue(reloaded.remove("DB_URL"))
            self.assertFalse(reloaded.remove("MISSING"))

            reloaded.rotate("pass-2-long-enough")
            with self.assertRaises(VaultAuthError):
                Vault.load(outside, "pass-1-long-enough", scrypt_n=1024)
            rotated = Vault.load(outside, "pass-2-long-enough", scrypt_n=1024)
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

    def test_legacy_v1_vault_loads_and_migrates_to_aead(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            payload = {"version": 1, "updated_at": "2026-01-01T00:00:00+00:00", "secrets": {"A": "1"}}
            envelope = encrypt_json(payload, "legacy-pass-123", version=1, n=1024)
            self.assertEqual(envelope["version"], 1)
            path.write_text(json.dumps(envelope), encoding="utf-8")

            legacy = Vault.load(path, "legacy-pass-123")
            self.assertEqual(legacy.get("A"), "1")

            backup = legacy.migrate()
            self.assertIsNotNone(backup)
            self.assertTrue(backup.is_file())
            self.assertEqual(json.loads(backup.read_text(encoding="utf-8"))["version"], 1)

            migrated = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(migrated["version"], 2)
            self.assertEqual(migrated["alg"], "AES-256-GCM")
            reloaded = Vault.load(path, "legacy-pass-123")
            self.assertEqual(reloaded.get("A"), "1")
            self.assertIsNone(reloaded.migrate())

            with self.assertRaises(VaultAuthError):
                Vault.load(backup, "wrong-pass-123")

    def test_create_rejects_short_passphrase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(VaultError):
                Vault.create(Path(tmp) / "vault.json", "short", scrypt_n=1024)

    def test_migration_rolls_back_when_commit_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            payload = {"version": 1, "updated_at": "2026-01-01T00:00:00+00:00", "secrets": {"A": "1"}}
            path.write_text(json.dumps(encrypt_json(payload, "legacy-pass-123", version=1, n=1024)), encoding="utf-8")
            original = path.read_bytes()
            vault = Vault.load(path, "legacy-pass-123")

            real_replace = os.replace
            calls = {"count": 0}

            def flaky_replace(src: object, dst: object) -> None:
                calls["count"] += 1
                if calls["count"] == 1:
                    raise OSError("simulated disk failure")
                real_replace(src, dst)

            with mock.patch("scrub.vault.os.replace", side_effect=flaky_replace):
                with self.assertRaises(OSError):
                    vault.migrate()

            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["version"], 1)
            self.assertTrue((Path(tmp) / "vault.json.v1.bak").is_file())


if __name__ == "__main__":
    unittest.main()
