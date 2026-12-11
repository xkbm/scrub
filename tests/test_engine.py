"""Tests for the core scrub redaction engine."""

import tempfile
import unittest
from pathlib import Path

from scrub.engine import ScrubConfig, load_allowlist, scrub_text


class TestEngine(unittest.TestCase):
    def test_redacts_common_secrets_and_preserves_consistency(self) -> None:
        raw = (
            "DB=postgres://admin:s3cr3tPass@db.internal:5432/prod\n"
            "OPENAI=sk-proj-abc1234567890XYZ9876543210\n"
            "GH=ghp_1234567890abcdef1234567890abcdef1234\n"
            "AWS=AKIAIOSFODNN7EXAMPLE\n"
            "User alice@example.com connected from 10.24.8.15\n"
            "Retry from 10.24.8.15 failed for alice@example.com\n"
            "Path: /home/carlos/projects/app/main.py\n"
        )
        res = scrub_text(raw)
        self.assertNotIn("s3cr3tPass", res.text)
        self.assertNotIn("sk-proj-abc1234567890XYZ9876543210", res.text)
        self.assertNotIn("ghp_1234567890abcdef1234567890abcdef1234", res.text)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", res.text)
        self.assertNotIn("alice@example.com", res.text)
        self.assertNotIn("10.24.8.15", res.text)
        self.assertNotIn("/home/carlos", res.text)

        self.assertIn("<DB_URL_1>", res.text)
        self.assertIn("<HOME_1>/projects/app/main.py", res.text)
        self.assertEqual(res.text.count("<IP_1>"), 2)
        self.assertEqual(res.text.count("<EMAIL_1>"), 2)

    def test_redacts_http_auth_urls_and_modern_platform_tokens(self) -> None:
        raw = (
            "WEBHOOK=https://ci_bot:superPass99@hooks.acme.io/deploy\n"
            "GITLAB=glpat-abcdefghijklmnop1234\n"
            "HF=hf_abcdefghijklmnopqrstuvwxyz1234\n"
            "NPM=npm_1234567890abcdefghijklmnopqrstuvwx\n"
        )
        res = scrub_text(raw)
        self.assertNotIn("superPass99", res.text)
        self.assertNotIn("glpat-", res.text)
        self.assertNotIn("hf_abcdef", res.text)
        self.assertNotIn("npm_123456", res.text)
        self.assertIn("<AUTH_URL_1>", res.text)
        self.assertEqual(res.total_redactions, 4)

    def test_redacts_multiline_private_key_and_windows_paths(self) -> None:
        raw = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n"
            "-----END RSA PRIVATE KEY-----\n"
            'Trace: File "C:\\Users\\kbm\\AppData\\Local\\app\\run.py", line 42\n'
            'JSON: {"api_key": "super_secret_value_99", "env": "prod"}\n'
        )
        res = scrub_text(raw)
        self.assertNotIn("MIIEowIBAAKCAQEA", res.text)
        self.assertNotIn("C:\\Users\\kbm", res.text)
        self.assertNotIn("super_secret_value_99", res.text)
        self.assertIn("<PRIVATE_KEY_1>", res.text)
        self.assertIn("<HOME_1>\\AppData\\Local\\app\\run.py", res.text)
        self.assertIn('"api_key": "<SECRET_1>"', res.text)

    def test_loopback_ip_only_redacted_in_strict_mode(self) -> None:
        raw = "Listening on 127.0.0.1:8080 and upstream 192.168.1.50\n"
        normal = scrub_text(raw)
        self.assertIn("127.0.0.1", normal.text)
        self.assertNotIn("192.168.1.50", normal.text)

        strict = scrub_text(raw, ScrubConfig(strict=True))
        self.assertNotIn("127.0.0.1", strict.text)
        self.assertNotIn("192.168.1.50", strict.text)

    def test_clean_code_has_zero_false_positives(self) -> None:
        clean = (
            "def add(a: int, b: int) -> int:\n"
            "    return a + b\n"
            "enabled = true\n"
        )
        res = scrub_text(clean)
        self.assertEqual(res.total_redactions, 0)
        self.assertEqual(res.text, clean)

    def test_entropy_mode_catches_unlabeled_high_entropy_token(self) -> None:
        raw = "payload=9fK2mP8xQ4vL7nR3zW6bY1cT5hJ0dG9sA\n"
        res = scrub_text(raw, ScrubConfig(entropy=True))
        self.assertNotIn("9fK2mP8xQ4vL7nR3zW6bY1cT5hJ0dG9sA", res.text)
        self.assertIn("<ENTROPY_1>", res.text)

    def test_allowlist_and_scrubignore_with_wildcards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ignore_file = Path(tmp) / ".scrubignore"
            ignore_file.write_text("# Safe internal subnet & test emails\n10.0.*\n*@example.com\n", encoding="utf-8")
            allow = load_allowlist(ignore_file)
            self.assertEqual(allow, ("10.0.*", "*@example.com"))

            raw = "Connect 10.0.4.25 -> 192.168.1.50 as dev@example.com or admin@acme.com\n"
            res = scrub_text(raw, ScrubConfig(allow=allow))
            self.assertIn("10.0.4.25", res.text)
            self.assertIn("dev@example.com", res.text)
            self.assertNotIn("192.168.1.50", res.text)
            self.assertNotIn("admin@acme.com", res.text)


if __name__ == "__main__":
    unittest.main()
