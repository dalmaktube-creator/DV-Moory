"""Quiet update output: capped logs, honest step bars, safe failure.

The owner asked for a few simple status lines instead of 50-100 log
lines, with the full log saved to a file that can never fill the
server disk, plus live Download/Install progress bars whose
percentages count real finished steps (never time estimates).
Rollback and the health-check gate must stay exactly as strong.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HELPER = ROOT / "scripts/update-log.py"
UPDATE = (ROOT / "scripts/update.sh").read_text(encoding="utf-8")
INSTALL = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
HEALTHCHECK = (ROOT / "scripts/healthcheck.sh").read_text(encoding="utf-8")


def run_helper(*args, data=b""):
    return subprocess.run(
        [sys.executable, str(HELPER), *args],
        input=data, capture_output=True, timeout=30)


class CapWriteTests(unittest.TestCase):
    def test_log_file_never_exceeds_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "update-20260101T000000Z-1.log"
            result = run_helper("cap-write", str(log),
                                "--max-bytes", "4096",
                                data=b"x" * 1_000_000)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertLessEqual(log.stat().st_size, 4096)
            self.assertIn(b"truncated", log.read_bytes())

    def test_small_log_kept_verbatim(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "update-20260101T000000Z-1.log"
            result = run_helper("cap-write", str(log), data=b"hello\n")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(log.read_bytes(), b"hello\n")

    def test_symlink_log_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            target.write_text("keep")
            link = Path(tmp) / "update-20260101T000000Z-1.log"
            link.symlink_to(target)
            result = run_helper("cap-write", str(link), data=b"boom")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(target.read_text(), "keep")


class PruneTests(unittest.TestCase):
    def make_logs(self, tmp, count, size):
        paths = []
        for index in range(count):
            path = Path(tmp) / f"update-202601{index + 1:02d}T000000Z-{index}.log"
            path.write_bytes(b"y" * size)
            os.utime(path, (1000 + index, 1000 + index))
            paths.append(path)
        return paths

    def test_prune_caps_count_and_total_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.make_logs(tmp, 10, 900_000)
            result = run_helper("prune", tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            kept = sorted(Path(tmp).glob("update-*.log"))
            self.assertLessEqual(len(kept), 5)
            self.assertLessEqual(
                sum(path.stat().st_size for path in kept), 5 * 1024 * 1024)
            # The newest log survives.
            self.assertTrue(
                (Path(tmp) / "update-20260110T000000Z-9.log").exists())

    def test_prune_ignores_other_files_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.make_logs(tmp, 8, 100)
            other = Path(tmp) / "audit.jsonl"
            other.write_text("keep")
            link = Path(tmp) / "update-20260109T000000Z-99.log"
            link.symlink_to(other)
            result = run_helper("prune", tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(other.read_text(), "keep")
            self.assertTrue(link.is_symlink())


class UpdateScriptTests(unittest.TestCase):
    def test_helper_installed_by_update_and_install(self):
        line = ('install -o root -g root -m 755 '
                '"$SOURCE/scripts/update-log.py" '
                '/usr/local/lib/moory/update-log.py')
        self.assertIn(line, UPDATE)
        self.assertIn(
            line.replace("$SOURCE/", "$SOURCE_DIR/"), INSTALL)

    def test_full_output_redirected_to_capped_log(self):
        self.assertIn('cap-write "$UPDATE_LOG"', UPDATE)
        self.assertIn('prune "$UPDATE_LOG_DIR"', UPDATE)
        self.assertIn('"$ROOT/logs/update"', UPDATE)

    def test_two_honest_step_bars(self):
        # Percentages come from finished named steps, with the step
        # count shown; no time-based estimate anywhere.
        self.assertIn("DOWNLOAD_TOTAL=2", UPDATE)
        self.assertIn("INSTALL_TOTAL=8", UPDATE)
        self.assertIn("done_steps * 100 / total_steps", UPDATE)
        self.assertIn('run_step Download 0 "$DOWNLOAD_TOTAL"', UPDATE)
        self.assertIn('run_step Install 1 "$INSTALL_TOTAL"', UPDATE)
        self.assertIn("health check (attempt $attempt)", UPDATE)

    def test_logs_dir_stays_owned_by_moory(self):
        # Regression: the updater once created $ROOT/logs as
        # root:root 700, so the service could no longer write
        # logs/audit.jsonl, the health check failed all 10 attempts
        # and every update rolled back. Only logs/update is root-only.
        self.assertIn(
            'install -d -o moory -g moory -m 750 "$ROOT/logs"', UPDATE)
        self.assertIn(
            'install -d -o root -g root -m 700 "$UPDATE_LOG_DIR"', UPDATE)
        self.assertNotIn('-o root -g root -m 700 "$ROOT/logs"', UPDATE)

    def test_healthcheck_self_heals_logs_ownership(self):
        # The broken updater sets logs root-only before pulling the
        # fix, so the newly installed health check must repair the
        # ownership (as root) before verifying audit writability.
        self.assertIn(
            'install -d -o moory -g moory -m 750 "$ROOT/logs"',
            HEALTHCHECK)
        self.assertIn(
            'runuser -u moory -- test -w "$ROOT/logs/audit.jsonl"',
            HEALTHCHECK)

    def test_minimal_line_bar_style(self):
        # Thin ━/─ line without brackets; mint Download, orange
        # Install; status grey while running, green only on complete.
        self.assertIn("bar+='━'", UPDATE)
        self.assertIn("bar+='─'", UPDATE)
        self.assertNotIn("bar+='█'", UPDATE)
        self.assertNotIn("bar+='░'", UPDATE)
        self.assertIn("colour='52;211;153'", UPDATE)
        self.assertIn("colour='251;146;60'", UPDATE)
        self.assertIn("status_colour='170;175;185'", UPDATE)
        self.assertIn("status_colour='74;222;128'", UPDATE)
        self.assertIn('"download complete"', UPDATE)
        self.assertIn('"install complete"', UPDATE)

    def test_animation_only_on_terminal(self):
        self.assertIn("[[ -t 1 && -z ${NO_COLOR:-} ]] && UPDATE_TTY=1",
                      UPDATE)
        self.assertIn("if (( UPDATE_TTY ))", UPDATE)

    def test_failure_shows_main_error_and_log_path(self):
        self.assertIn("Main error:", UPDATE)
        self.assertIn("Full update log:", UPDATE)
        self.assertIn("fail_update", UPDATE)

    def test_rollback_and_health_gate_unchanged(self):
        self.assertIn("rollback() {", UPDATE)
        self.assertIn("trap on_update_error ERR", UPDATE)
        self.assertIn("/usr/local/lib/moory/healthcheck.sh --public", UPDATE)
        self.assertIn(
            'fail_update "Updated runtime failed end-to-end health checks',
            UPDATE)
        self.assertIn("Moory updated successfully.", UPDATE)


if __name__ == "__main__":
    unittest.main()
