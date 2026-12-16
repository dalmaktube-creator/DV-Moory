"""Fast update: reuse the venv when dependencies are unchanged.

The owner approved: if requirements.lock did not change, keep the
current Python environment and copy only the new code; remove the
second pip install and the duplicate download; keep rollback, the
health gate and honest progress bars; a changed lock takes the full
path. Installs from before the deps stamp existed (the currently
installed version) must still be recognised safely.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UPDATE = (ROOT / "scripts/update.sh").read_text(encoding="utf-8")
INSTALL = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")


def helpers():
    start = UPDATE.index("# --- fast-update helpers ---")
    end = UPDATE.index("# --- end fast-update helpers ---")
    return UPDATE[start:end]


class FastUpdateScriptTests(unittest.TestCase):
    def test_no_second_pip_install_or_duplicate_download(self):
        self.assertNotIn("--force-reinstall", UPDATE)
        self.assertEqual(UPDATE.count('bin/pip" install'), 1)
        # fetch once, then fast-forward locally; pull would fetch again.
        self.assertIn('git -C "$SOURCE" fetch --prune origin', UPDATE)
        self.assertIn('git -C "$SOURCE" merge --ff-only origin/main', UPDATE)
        self.assertNotIn("pull --ff-only", UPDATE)

    def test_fast_and_full_paths_with_honest_bars(self):
        self.assertIn("can_reuse_venv", UPDATE)
        self.assertIn("FAST_UPDATE=1", UPDATE)
        self.assertIn("INSTALL_TOTAL=5", UPDATE)
        self.assertIn("INSTALL_TOTAL=8", UPDATE)
        # The fast-path note goes to the log only; printing it between
        # the Download and Install bars breaks the two-bar display.
        self.assertIn("printf '%s\\n' \"Dependencies unchanged; reusing", UPDATE)
        self.assertNotIn('say "Dependencies unchanged', UPDATE)
        # Full path still builds a fresh venv and swaps it in.
        self.assertIn('python3 -m venv "$NEXT_VENV"', UPDATE)
        self.assertIn('mv "$NEXT_VENV" "$ROOT/venv"', UPDATE)
        self.assertIn("relocate_venv", UPDATE)

    def test_update_and_install_guarantee_age_dependency(self):
        # Regression: pre-age installs never received age from an
        # update, so transfer failed at /hello on the new server.
        self.assertIn("ensure_age_dependency", UPDATE)
        self.assertIn("apt-get install --no-upgrade -y age", UPDATE)
        self.assertIn("command -v age-keygen", UPDATE)
        self.assertRegex(INSTALL, r"apt-get install[^\n]*\bage\b")

    def test_rollback_and_health_gate_kept(self):
        self.assertIn("rollback() {", UPDATE)
        self.assertIn("VENV_SWAPPED", UPDATE)
        self.assertIn("/usr/local/lib/moory/healthcheck.sh --public", UPDATE)
        self.assertIn(
            'fail_update "Updated runtime failed end-to-end health checks',
            UPDATE)
        # Swap flag set before the first mv, so an interrupt
        # between the moves still rolls the old venv back; the
        # unsafe-module check must roll back, not exit past it.
        self.assertLess(UPDATE.index("VENV_SWAPPED=1"),
                        UPDATE.index('mv "$ROOT/venv" "$PREVIOUS_VENV"'))
        self.assertIn('fail_update "Install failed: unsafe app module',
                      UPDATE)

    def test_power_loss_venv_previous_restored_not_deleted(self):
        # Power loss between the venv moves: $ROOT/venv missing,
        # .venv-previous is the only healthy environment.
        restore = 'mv "$PREVIOUS_VENV" "$ROOT/venv"'
        self.assertIn('[[ ! -d $ROOT/venv && -d $PREVIOUS_VENV ]]',
                      UPDATE)
        self.assertLess(UPDATE.index(restore),
                        UPDATE.index('rm -rf "$PREVIOUS_VENV"'))

    def test_install_and_update_stamp_the_venv(self):
        self.assertIn('> "$ROOT/venv/.moory-deps"', INSTALL)
        self.assertIn('> "$NEXT_VENV/.moory-deps"', UPDATE)
        self.assertIn('> "$ROOT/venv/.moory-deps"', UPDATE)


class ReuseDecisionTests(unittest.TestCase):
    """Run the real shell helpers against a fake venv."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.venv = base / "venv"
        (self.venv / "bin").mkdir(parents=True)
        wrapper = self.venv / "bin" / "python"
        wrapper.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
        wrapper.chmod(0o755)
        # Fake installed distribution: demo-pkg 1.2.3.
        site = base / "site"
        dist = site / "demo_pkg-1.2.3.dist-info"
        dist.mkdir(parents=True)
        (dist / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: demo-pkg\nVersion: 1.2.3\n",
            encoding="utf-8")
        self.env = dict(os.environ, PYTHONPATH=str(site))
        self.lock = base / "requirements.lock"
        self.lock.write_text("demo-pkg==1.2.3\n", encoding="utf-8")
        self.pyver = f"{sys.version_info.major}.{sys.version_info.minor}"

    def tearDown(self):
        self.tmp.cleanup()

    def can_reuse(self, old_hash, new_hash, pyver=None):
        script = helpers() + (
            f'\ncan_reuse_venv "{self.venv}" "{self.lock}" '
            f'"{old_hash}" "{new_hash}" "{pyver or self.pyver}"\n')
        result = subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True,
            env=self.env, timeout=30)
        return result.returncode == 0

    def test_current_install_without_stamp_reuses_when_lock_same(self):
        # The currently installed version has no stamp; identical lock
        # before/after download plus matching versions means reuse.
        self.assertTrue(self.can_reuse("abc", "abc"))

    def test_changed_lock_takes_full_path(self):
        self.assertFalse(self.can_reuse("abc", "def"))

    def test_stamp_match_reuses_even_without_old_hash(self):
        (self.venv / ".moory-deps").write_text(
            f"def {self.pyver}\n", encoding="utf-8")
        self.assertTrue(self.can_reuse("", "def"))

    def test_rolled_back_venv_with_wrong_versions_not_reused(self):
        # Lock in the checkout already matches the new one, but the
        # venv still holds older versions after a rollback.
        self.lock.write_text("demo-pkg==9.9.9\n", encoding="utf-8")
        self.assertFalse(self.can_reuse("abc", "abc"))

    def test_python_version_change_takes_full_path(self):
        self.assertFalse(self.can_reuse("abc", "abc", pyver="0.0"))

    def test_missing_venv_takes_full_path(self):
        (self.venv / "bin" / "python").unlink()
        self.assertFalse(self.can_reuse("abc", "abc"))

    def test_environment_marker_line_matches_real_lock(self):
        # The real lock carries tomli with a python_version marker;
        # the marker must be evaluated, not rejected outright
        # (which silently disabled every fast update).
        if sys.version_info >= (3, 11):
            self.lock.write_text(
                'demo-pkg==1.2.3\n'
                'tomli==2.2.1; python_version < "3.11"\n',
                encoding="utf-8")
            self.assertTrue(self.can_reuse("abc", "abc"))
        else:
            # On Python 3.10 the marker applies, so a wrong pinned
            # version must take the full path (the CI venv really
            # has tomli 2.2.1 installed from the lock).
            self.lock.write_text(
                'demo-pkg==1.2.3\n'
                'tomli==9.9.9; python_version < "3.11"\n',
                encoding="utf-8")
            self.assertFalse(self.can_reuse("abc", "abc"))
        # The full hashed lock carries sys_platform / python_full_version
        # markers and hash continuations; they are evaluated, while
        # unknown marker forms still fail closed to the full path.
        self.lock.write_text(
            'demo-pkg==1.2.3; sys_platform == "linux" \\\n'
            '    --hash=sha256:' + 'a' * 64 + '\n',
            encoding="utf-8")
        self.assertTrue(self.can_reuse("abc", "abc"))
        self.lock.write_text(
            'demo-pkg==1.2.3; unknown_marker == "x"\n',
            encoding="utf-8")
        self.assertFalse(self.can_reuse("abc", "abc"))


class RelocateVenvTests(unittest.TestCase):
    def test_shebangs_rewritten_without_reinstall(self):
        with tempfile.TemporaryDirectory() as tmp:
            venv = Path(tmp) / "venv"
            (venv / "bin").mkdir(parents=True)
            pip = venv / "bin" / "pip"
            pip.write_text("#!/old/staging/bin/python\nprint('pip')\n",
                           encoding="utf-8")
            pip.chmod(0o755)
            activate = venv / "bin" / "activate"
            activate.write_text("VIRTUAL_ENV=/old/staging\n",
                                encoding="utf-8")
            script = helpers() + f'\nrelocate_venv /old/staging "{venv}"\n'
            result = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True,
                timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"#!{venv}/bin/python",
                          pip.read_text(encoding="utf-8"))
            self.assertIn(f"VIRTUAL_ENV={venv}",
                          activate.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
