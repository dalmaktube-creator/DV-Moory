"""Terminal color rules: green confirmed, amber warning, plain off-tty."""
import importlib.util
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "transfer", ROOT / "scripts/transfer.py")
transfer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transfer)


class TerminalColorTests(unittest.TestCase):
    def test_plain_when_not_tty(self):
        with mock.patch.object(sys.stdout, "isatty", return_value=False):
            self.assertEqual(transfer._ok_line("OK"), "OK")
            self.assertEqual(transfer._command_line("cmd"), "cmd")

    def test_no_color_respected(self):
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}), \
                mock.patch.object(sys.stdout, "isatty", return_value=True):
            self.assertEqual(transfer._warn_line("WARNING"), "WARNING")

    def test_colors_on_tty(self):
        env = {k: v for k, v in os.environ.items() if k != "NO_COLOR"}
        env["TERM"] = "xterm"
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(sys.stdout, "isatty", return_value=True):
            self.assertTrue(transfer._ok_line("OK").startswith("\033[38;5;114m"))
            self.assertTrue(transfer._warn_line("W").startswith("\033[38;5;221m"))
            self.assertTrue(transfer._heading("H").startswith("\033[1;38;5;80m"))

    def test_menu_script_respects_no_color(self):
        text = (ROOT / "scripts/moory").read_text(encoding="utf-8")
        self.assertIn("NO_COLOR", text)
        self.assertIn("-t 1", text)


if __name__ == "__main__":
    unittest.main()
