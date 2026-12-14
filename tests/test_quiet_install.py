"""Quiet install/transfer output, same style as the update bars.

Owner regression: the transfer bootstrap dumped full apt/git output
(and install dumped apt/pip) into the terminal. Now every entry
point shows Minimal Line Download/Install bars, sends the full
output to a size-capped log, and on failure shows the main error
plus the log path. Pipes stay plain; the ticked preflight stays.
"""
import os
import re
import subprocess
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



ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _extract(text, start, end):
    return text[text.index(start):text.index(end)]


class NarrowTerminalBarTests(unittest.TestCase):
    """Regression: on a phone terminal (Termius, ~40-50 columns)
    the fixed 28-char bar made the progress line wrap, so every
    animation frame printed on a fresh line (dozens of stacked
    Download/Install lines) instead of rewriting one line. The
    rendered line must always fit width-1 columns, keeping the
    stage label, percentage and step count."""

    def run_bar(self, snippet, call, width):
        env = {**os.environ, "COLUMNS": str(width),
               "TERM": "xterm-256color"}
        # Bytes, not text=True: universal-newline decoding turns the
        # bar's \r rewrites into extra \n lines, so the rendered
        # output looks wrapped/stacked even when the bar is correct.
        result = subprocess.run(
            ["bash", "-c", snippet + "\n" + call],
            capture_output=True, env=env, timeout=30,
            stdin=subprocess.DEVNULL)
        self.assertEqual(result.returncode, 0,
                         result.stderr.decode("utf-8", "replace"))
        return ANSI.sub(
            "", result.stdout.decode("utf-8", "replace")).replace("\r", "")

    def bars(self):
        mq_call = ("MQ_TTY=1; MQ_SPINNER='|/-\\\\'; MQ_SPIN=0; "
                   "mq_bar Install 3 5 'health check (attempt 6)'")
        update = (ROOT / "scripts/update.sh").read_text(
            encoding="utf-8")
        return [
            (_extract(text, "mq_term_width() {", "mq_finish_line"),
             mq_call)
            for text in (BOOTSTRAP_INSTALL, INSTALL, BOOTSTRAP)
        ] + [(
            _extract(update, "bar_term_width() {", "finish_bar_line"),
            "exec 3>&1; UPDATE_TTY=1; SPINNER_FRAMES='|/-\\\\'; "
            "SPINNER_INDEX=0; render_bar Install 3 5 "
            "'health check (attempt 6)' >/dev/null",
        )]

    def test_line_never_wraps_on_narrow_terminal(self):
        for index, (snippet, call) in enumerate(self.bars()):
            for width in (40, 45, 50, 60, 80):
                visible = self.run_bar(snippet, call, width)
                # Leading blank line + two-space indent included:
                # the bar line itself must still fit width-1.
                self.assertTrue(visible.startswith("\n  Install"),
                                f"bar {index}: {visible!r}")
                self.assertLessEqual(
                    len(visible.splitlines()[-1]), width - 1,
                    f"width={width}: {visible!r}")
                self.assertIn("Install", visible)
                self.assertIn("60%", visible)
                self.assertIn("(3/5)", visible)

    def test_narrow_bar_shrinks_and_status_shortens(self):
        for snippet, call in self.bars():
            visible = self.run_bar(snippet, call, 40)
            bar_chars = visible.count("━") + visible.count("─")
            self.assertLess(bar_chars, 28)
            self.assertGreaterEqual(bar_chars, 4)
            self.assertIn("…", visible)

    def test_wide_terminal_keeps_full_bar_and_status(self):
        for snippet, call in self.bars():
            visible = self.run_bar(snippet, call, 100)
            self.assertEqual(
                visible.count("━") + visible.count("─"), 28)
            self.assertIn("health check (attempt 6)", visible)

    def test_pipe_output_stays_plain_and_full(self):
        for text in (BOOTSTRAP_INSTALL, INSTALL, BOOTSTRAP):
            snippet = _extract(text, "mq_term_width() {",
                               "mq_finish_line")
            visible = self.run_bar(
                snippet,
                "MQ_TTY=0; MQ_SPINNER='|/-\\\\'; MQ_SPIN=0; "
                "mq_bar Install 3 5 'health check (attempt 6)'",
                40)
            self.assertIn("health check (attempt 6)", visible)
            self.assertNotIn("\x1b", visible)
            # Pipe output stays plain: no indent/blank padding.
            self.assertTrue(visible.startswith("Install"), repr(visible))

    def test_blank_line_after_bar_block(self):
        for index, text in enumerate(
                (BOOTSTRAP_INSTALL, INSTALL, BOOTSTRAP)):
            snippet = _extract(text, "mq_term_width() {", "mq_fail() {")
            visible = self.run_bar(
                snippet,
                "MQ_TTY=1; MQ_SPINNER='|/-\\\\'; MQ_SPIN=0; "
                "mq_bar Install 5 5 'install complete'; mq_finish_line",
                80)
            self.assertTrue(visible.startswith("\n  Install"),
                            f"bar {index}: {visible!r}")
            self.assertTrue(visible.endswith("\n\n"), repr(visible))
        update = (ROOT / "scripts/update.sh").read_text(
            encoding="utf-8")
        snippet = _extract(update, "bar_term_width() {",
                           "close_update_log() {")
        visible = self.run_bar(
            snippet,
            "exec 3>&1; UPDATE_TTY=1; SPINNER_FRAMES='|/-\\\\'; "
            "SPINNER_INDEX=0; render_bar Install 5 5 "
            "'install complete' >/dev/null; finish_bar_line",
            80)
        self.assertTrue(visible.startswith("\n  Install"), repr(visible))
        self.assertTrue(visible.endswith("\n\n"), repr(visible))

    def test_no_blank_line_between_download_and_install_bars(self):
        # Regression: finish after Download printed a blank line and
        # the Install bar printed its leading blank line too, leaving
        # a wide gap between the two bars. The block keeps one blank
        # line above and below, none between the bars.
        for index, text in enumerate(
                (BOOTSTRAP_INSTALL, INSTALL, BOOTSTRAP)):
            snippet = _extract(text, "mq_term_width() {", "mq_fail() {")
            visible = self.run_bar(
                snippet,
                "MQ_TTY=1; MQ_SPINNER='|/-\\\\'; MQ_SPIN=0; "
                "mq_bar Download 2 2 'download complete'; mq_next_line; "
                "mq_bar Install 0 5 'checking new code'; mq_finish_line",
                80)
            self.assertTrue(visible.startswith("\n  Download"),
                            f"bar {index}: {visible!r}")
            self.assertNotIn("\n\n", visible[:-1], repr(visible))
            self.assertTrue(visible.endswith("\n\n"), repr(visible))
            lines = visible.splitlines()
            # Leading blank, Download, Install, trailing blank:
            # no blank line between the two bars themselves.
            self.assertEqual(len(lines), 4, repr(visible))
            self.assertIn("Install", lines[2])
        update = (ROOT / "scripts/update.sh").read_text(
            encoding="utf-8")
        self.assertIn("next_bar_line\n# Fast path", update)
        snippet = _extract(update, "bar_term_width() {",
                           "close_update_log() {")
        visible = self.run_bar(
            snippet,
            "exec 3>&1; UPDATE_TTY=1; SPINNER_FRAMES='|/-\\\\'; "
            "SPINNER_INDEX=0; "
            "render_bar Download 2 2 'download complete' >/dev/null; "
            "next_bar_line; "
            "render_bar Install 0 5 'checking new code' >/dev/null; "
            "finish_bar_line",
            80)
        self.assertTrue(visible.startswith("\n  Download"),
                        repr(visible))
        self.assertNotIn("\n\n", visible[:-1], repr(visible))
        self.assertTrue(visible.endswith("\n\n"), repr(visible))
        self.assertEqual(len(visible.splitlines()), 3, repr(visible))

    def test_width_read_from_terminal_not_assumed(self):
        update = (ROOT / "scripts/update.sh").read_text(
            encoding="utf-8")
        for text in (BOOTSTRAP_INSTALL, INSTALL, BOOTSTRAP, update):
            self.assertIn("COLUMNS", text)
            self.assertIn("stty size", text)
            self.assertIn("tput cols", text)


if __name__ == "__main__":
    unittest.main()
