"""Quiet install/transfer output, same style as the update bars.

Owner regression: the transfer bootstrap dumped full apt/git output
(and install dumped apt/pip) into the terminal. Now every entry
point shows Minimal Line Download/Install bars, sends the full
output to a size-capped log, and on failure shows the main error
plus the log path. Pipes stay plain; the ticked preflight stays.
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_transfer_bundle as tb

transfer = tb.transfer
BOOTSTRAP_INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")
INSTALL = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
BOOTSTRAP = transfer.bootstrap_script(
    {"source_commit": "a" * 40, "domain": "moory.example.org",
     "https_port": 443}, "tok")
PERSIAN = re.compile(r"[\u0600-\u06ff]")


class QuietOutputTests(unittest.TestCase):
    def test_minimal_line_style_everywhere(self):
        for text in (BOOTSTRAP_INSTALL, INSTALL, BOOTSTRAP):
            self.assertIn("52;211;153", text)    # Download mint
            self.assertIn("251;146;60", text)    # Install orange
            self.assertIn("74;222;128", text)    # green = complete
            self.assertIn("━", text)
            self.assertIn("done_steps * 100 / total_steps", text)

    def test_capped_log_everywhere(self):
        for text in (BOOTSTRAP_INSTALL, INSTALL, BOOTSTRAP):
            self.assertIn("1048576", text)       # 1 MiB per log
            self.assertIn("5242880", text)       # 5 MiB total, newest 5
            self.assertIn('>>"$MQ_LOG" 2>&1', text)
            self.assertIn("Full log:", text)

    def test_noisy_commands_run_quietly(self):
        self.assertIn('mq_run Download 0 2 "installing system packages"',
                      BOOTSTRAP_INSTALL)
        self.assertIn('mq_run Download 1 2 "downloading Moory source"',
                      BOOTSTRAP_INSTALL)
        self.assertIn('mq_run Install 0 4 "installing system packages"',
                      INSTALL)
        self.assertIn(
            'mq_run Install 1 4 "installing Python dependencies"', INSTALL)
        self.assertIn('mq_run Install 3 4 "configuring Moory"', INSTALL)
        self.assertIn('mq_run Download 1 4 "installing system packages"',
                      BOOTSTRAP)
        self.assertIn('mq_run Download 2 4 "downloading Moory source"',
                      BOOTSTRAP)
        # No bare noisy command at top level in any entry point.
        for text in (BOOTSTRAP_INSTALL, INSTALL, BOOTSTRAP):
            self.assertIsNone(re.search(r"(?m)^apt-get ", text))
            self.assertIsNone(re.search(r"(?m)^git clone ", text))
            self.assertIsNone(re.search(r'(?m)^"\$ROOT/venv/bin/pip"', text))

    def test_pipe_output_is_plain(self):
        for text in (BOOTSTRAP_INSTALL, INSTALL, BOOTSTRAP):
            self.assertIn("[[ -t 1 && -z ${NO_COLOR:-} ]]", text)

    def test_preflight_ticks_stay_before_install(self):
        preflight = BOOTSTRAP.index("Checking the new server")
        self.assertLess(preflight, BOOTSTRAP.index(
            'mq_run Download 1 4 "installing system packages"'))
        self.assertIn("✓", BOOTSTRAP)
        self.assertIn("the link was not used", BOOTSTRAP)

    def test_no_persian_in_terminal_output(self):
        for text in (BOOTSTRAP_INSTALL, INSTALL, BOOTSTRAP):
            self.assertIsNone(PERSIAN.search(text))

    def test_receive_bars_and_inherited_installer_output(self):
        source = (ROOT / "scripts/transfer.py").read_text(encoding="utf-8")
        # One Download bar for the whole transfer: the bootstrap does
        # not print its own "download complete" bar, the receiver
        # continues the same bar (3/4 bundle, 4/4 complete).
        self.assertNotIn("download complete", BOOTSTRAP)
        self.assertIn("3 if continued else 0, 4 if continued else 2",
                      source)
        self.assertIn("4 if continued else 2, 4 if continued else 2",
                      source)
        self.assertIn('"downloading encrypted bundle"', source)
        # The pinned installer's own quiet bars reach the terminal
        # instead of being captured and discarded.
        self.assertIn("proc = subprocess.run(\n        [str(installer)",
                      source)


    def test_useradd_warning_goes_to_log_not_bar(self):
        # useradd warns when the home dir already exists (transferred
        # /srv/moory); it must not break into the progress bar.
        self.assertRegex(
            INSTALL,
            r"useradd --system[^\n]*\n\s+>>\"\$MQ_LOG\" 2>&1")

    def test_error_shows_tail_not_head(self):
        update = (ROOT / "scripts/update.sh").read_text(encoding="utf-8")
        transfer_src = (ROOT / "scripts/transfer.py").read_text(
            encoding="utf-8")
        for text in (BOOTSTRAP_INSTALL, INSTALL, BOOTSTRAP, update):
            self.assertNotIn("cut -c1-300", text)
            self.assertIn("${detail: -297}", text)
        self.assertNotIn("[:400]", transfer_src)
        self.assertIn("_error_tail(data)", transfer_src)

    def test_no_duplicate_install_step_bars(self):
        # Intermediate bars reuse the same terminal line as the next
        # mq_run instead of committing a duplicate step line.
        self.assertNotIn(
            'mq_bar Install 1 4 "preparing configuration"; mq_finish_line',
            INSTALL)
        self.assertNotIn(
            'mq_bar Install 2 4 "installing Moory files"; mq_finish_line',
            INSTALL)


if __name__ == "__main__":
    unittest.main()
