"""Tests for reversible AI round-trip (scrub -> AI edit -> restore)."""

import os
import stat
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

    def test_save_map_creates_backup_and_atomic_replace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            map_file = Path(tmp) / ".scrub-map.json"
            backup_file = Path(tmp) / ".scrub-map.json.bak"

            save_map(map_file, {"<IP_1>": "10.1.1.10"})
            self.assertFalse(backup_file.exists())

            save_map(map_file, {"<IP_1>": "10.1.1.10", "<IP_2>": "10.1.1.20"})
            self.assertTrue(backup_file.is_file())
            self.assertEqual(load_map(backup_file), {"<IP_1>": "10.1.1.10"})
            self.assertEqual(load_map(map_file), {"<IP_1>": "10.1.1.10", "<IP_2>": "10.1.1.20"})

            leftover_tmps = [p for p in Path(tmp).iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftover_tmps, [])

            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(map_file.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(backup_file.stat().st_mode), 0o600)

    def test_load_map_recovers_from_backup_when_primary_corrupted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            map_file = Path(tmp) / ".scrub-map.json"
            save_map(map_file, {"<IP_1>": "10.1.1.10"})
            save_map(map_file, {"<IP_1>": "10.1.1.10", "<IP_2>": "10.1.1.20"})

            # Simulate interrupted/corrupted primary map
            map_file.write_text('{"version": 1, "mapping": ', encoding="utf-8")
            recovered = load_map(map_file)
            self.assertEqual(recovered, {"<IP_1>": "10.1.1.10"})


if __name__ == "__main__":
    unittest.main()
