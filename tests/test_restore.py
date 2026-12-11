"""Tests for reversible AI round-trip (scrub -> AI edit -> restore)."""

import tempfile
import unittest
from pathlib import Path

from scrub.engine import ScrubConfig, load_map, restore_text, save_map, scrub_text


class TestRestore(unittest.TestCase):
    def test_full_reversible_round_trip(self) -> None:
        original_log = (
            "ERROR: Connection failed to postgres://svc:pass99@10.0.2.15:5432/orders\n"
            "Owner: dev@acme.io at /Users/kbm/work/api/server.py\n"
        )
        res = scrub_text(original_log)
        self.assertIn("<DB_URL_1>", res.text)
        self.assertIn("<EMAIL_1>", res.text)
        self.assertIn("<HOME_1>/work/api/server.py", res.text)

        # Simulate AI returning a fix using the placeholders
        ai_fix = (
            "# Updated config for <EMAIL_1>\n"
            "DATABASE_URL = '<DB_URL_1>'\n"
            "SCRIPT_PATH = '<HOME_1>/work/api/server.py'\n"
        )
        restored = restore_text(ai_fix, res.mapping)
        self.assertIn("dev@acme.io", restored)
        self.assertIn("postgres://svc:pass99@10.0.2.15:5432/orders", restored)
        self.assertIn("/Users/kbm/work/api/server.py", restored)

    def test_map_persistence_and_reuse_across_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            map_file = Path(tmp) / ".scrub-map.json"
            first = scrub_text("Host 10.1.1.10\n")
            save_map(map_file, first.mapping)

            loaded = load_map(map_file)
            second = scrub_text("Host 10.1.1.20 and 10.1.1.10\n", ScrubConfig(existing_map=loaded))
            self.assertIn("Host <IP_2> and <IP_1>", second.text)

    def test_restore_does_not_collide_ip1_with_ip10(self) -> None:
        mapping = {f"<IP_{i}>": f"10.0.0.{i}" for i in range(1, 12)}
        restored = restore_text("a=<IP_1> b=<IP_10>", mapping)
        self.assertEqual(restored, "a=10.0.0.1 b=10.0.0.10")


if __name__ == "__main__":
    unittest.main()
