"""End-to-end CLI tests for scrub."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scrub.cli import main


class TestCLI(unittest.TestCase):
    def test_stdin_json_and_check_flag(self) -> None:
        raw = "Authorization: Bearer abcdef1234567890abcdef\n"
        out_buf = io.StringIO()
        with patch("sys.stdin", io.StringIO(raw)), redirect_stdout(out_buf):
            code = main(["-f", "json", "--check"])

        self.assertEqual(code, 1)
        data = json.loads(out_buf.getvalue())
        self.assertEqual(data["total_redactions"], 1)
        self.assertIn("<BEARER_1>", data["text"])

    def test_file_scrub_and_restore_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            log_file = ws / "app.log"
            map_file = ws / ".scrub-map.json"
            ai_file = ws / "fix.txt"

            log_file.write_text("email=ops@corp.com\nip=10.9.8.7\n", encoding="utf-8")

            scrub_out = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(scrub_out), redirect_stderr(err_buf):
                code1 = main(["--map", str(map_file), str(log_file)])
            self.assertEqual(code1, 0)
            self.assertIn("<EMAIL_1>", scrub_out.getvalue())
            self.assertIn("<IP_1>", scrub_out.getvalue())

            ai_file.write_text("Notify <EMAIL_1> about <IP_1>\n", encoding="utf-8")
            restore_out = io.StringIO()
            with redirect_stdout(restore_out):
                code2 = main(["restore", "--map", str(map_file), str(ai_file)])
            self.assertEqual(code2, 0)
            self.assertEqual(restore_out.getvalue(), "Notify ops@corp.com about 10.9.8.7\n")


if __name__ == "__main__":
    unittest.main()
