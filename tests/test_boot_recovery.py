"""Boot recovery for interrupted updates: a power loss mid-update
must be recovered automatically when Moory starts (restore the
previous version before the service serves, then prove it
healthy), never only on the next update run -- and a healthy
install with no journal must not be touched at all."""
import fcntl
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
UPDATE = (ROOT / "scripts/update.sh").read_text(encoding="utf-8")
INSTALL = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
UNINSTALL = (ROOT / "scripts/uninstall.sh").read_text(encoding="utf-8")
TRANSFER = (ROOT / "scripts/transfer.py").read_text(encoding="utf-8")
SERVICE = (ROOT / "systemd/moory.service").read_text(encoding="utf-8")
RECOVERY_UNIT = (ROOT / "systemd/moory-update-recovery.service").read_text(
    encoding="utf-8")
HEALTH_UNIT = (
    ROOT / "systemd/moory-update-recovery-health.service").read_text(
    encoding="utf-8")


def journal_functions():
    start = UPDATE.index("# --- Power-loss journal")
    end = UPDATE.index("recover_interrupted_update\ncleanup_orphan_backups")
    return UPDATE[start:end]


class Sandbox:
    """A mixed half-updated install plus a journal pointing at the
    previous version, with systemctl and the health gate stubbed
    and recorded."""

    def __init__(self, base, phase="venv-swapping", journal=True,
                 health_exit=0):
        self.base = Path(base)
        self.root = self.base / "srv/moory"
        (self.root / "app").mkdir(parents=True)
        (self.root / "app/server.py").write_text("new-mixed\n")
        (self.root / "venv").mkdir()
        (self.root / "venv/marker").write_text("new\n")
        previous = self.root / ".venv-previous"
        previous.mkdir()
        (previous / "marker").write_text("old\n")
        self.backup = self.base / "root/moory-update-backup.ABC123"
        (self.backup / "0").mkdir(parents=True)
        (self.backup / "0/server.py").write_text("old\n")
        journal_dir = self.base / "var/lib/moory/update-journal"
        journal_dir.mkdir(parents=True)
        self.journal = journal_dir / "journal"
        if journal:
            self.journal.write_text(
                f"phase={phase}\n"
                f"backup={self.backup}\n"
                f"root={self.root}\n"
                "old_head=\nnew_head=\nvenv_swapped=1\n")
        fake_bin = self.base / "bin"
        fake_bin.mkdir()
        self.systemctl_log = self.base / "systemctl.log"
        systemctl = fake_bin / "systemctl"
        systemctl.write_text(
            "#!/bin/sh\n"
            'echo "$@" >> "$SYSTEMCTL_LOG"\n'
            'if [ "$1" = is-failed ]; then exit 1; fi\n'
            "exit 0\n")
        systemctl.chmod(0o755)
        healthcheck = fake_bin / "healthcheck.sh"
        healthcheck.write_text(f"#!/bin/sh\nexit {health_exit}\n")
        healthcheck.chmod(0o755)
        self.env = dict(
            os.environ,
            PATH=f"{fake_bin}:{os.environ['PATH']}",
            SYSTEMCTL_LOG=str(self.systemctl_log),
            MOORY_UPDATE_JOURNAL=str(self.journal),
            MOORY_HEALTHCHECK=str(healthcheck),
            MOORY_RECOVERY_HEALTH_TIMEOUT_SECONDS="2")

    def run(self, call):
        script = f"""
ROOT={self.root}
SOURCE={self.base}/source
PREVIOUS_VENV=$ROOT/.venv-previous
BACKUP=""
OLD_SOURCE_HEAD=""
NEW_SOURCE_HEAD=""
VENV_SWAPPED=0
RECOVERY_MODE=""
MANAGED_PATHS=("$ROOT/app")
say() {{ printf '%s\\n' "$*"; }}
{journal_functions()}
{call}
echo "RC=$?"
"""
        # Point the absolute backup location at the sandbox.
        script = script.replace("/root/moory-update-backup",
                                f"{self.base}/root/moory-update-backup")
        result = subprocess.run(["bash", "-c", script], env=self.env,
                                capture_output=True, text=True, timeout=60)
        rc = None
        for line in result.stdout.splitlines():
            if line.startswith("RC="):
                rc = int(line[3:])
        self.assert_rc = rc
        return result

    def systemctl_calls(self):
        if not self.systemctl_log.exists():
            return []
        return self.systemctl_log.read_text().splitlines()


class BootRecoveryTests(unittest.TestCase):
    def test_boot_restores_previous_version_before_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = Sandbox(tmp)
            result = box.run("recover_at_boot")
            self.assertEqual(box.assert_rc, 0, result.stderr)
            self.assertEqual((box.root / "app/server.py").read_text(),
                             "old\n")
            self.assertEqual((box.root / "venv/marker").read_text(),
                             "old\n")
            # Journal and backup survive until health is proven, so
            # a second power loss restores again instead of losing
            # the previous version.
            self.assertTrue(box.journal.exists())
            self.assertTrue(box.backup.exists())
            # Restored units are reloaded, but Moory is not restarted
            # from here: its start job is queued behind the recovery
            # unit and a blocking restart would deadlock.
            self.assertIn("daemon-reload", box.systemctl_calls())
            self.assertFalse(
                any("restart" in call for call in box.systemctl_calls()),
                box.systemctl_calls())

    def test_health_proof_clears_journal_and_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = Sandbox(tmp, health_exit=0)
            result = box.run("recover_at_boot && recover_health")
            self.assertEqual(box.assert_rc, 0, result.stderr)
            self.assertEqual((box.root / "app/server.py").read_text(),
                             "old\n")
            self.assertFalse(box.journal.exists())
            self.assertFalse(box.backup.exists())

    def test_failed_health_proof_is_reported_and_keeps_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = Sandbox(tmp, health_exit=1)
            result = box.run("recover_at_boot && recover_health")
            self.assertNotEqual(box.assert_rc, 0)
            self.assertIn("could not prove the previous version healthy",
                          result.stderr)
            self.assertIn("journalctl -u moory", result.stderr)
            # Kept for the next boot / update retry.
            self.assertTrue(box.journal.exists())
            self.assertTrue(box.backup.exists())

    def test_no_journal_means_no_interference(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = Sandbox(tmp, journal=False)
            result = box.run("recover_at_boot && recover_health")
            self.assertEqual(box.assert_rc, 0, result.stderr)
            self.assertEqual((box.root / "app/server.py").read_text(),
                             "new-mixed\n")
            self.assertEqual((box.root / "venv/marker").read_text(),
                             "new\n")
            self.assertEqual(box.systemctl_calls(), [])

    def test_committed_journal_only_cleans_up(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = Sandbox(tmp, phase="committed")
            result = box.run("recover_at_boot")
            self.assertEqual(box.assert_rc, 0, result.stderr)
            # The healthy new version is left exactly as it is.
            self.assertEqual((box.root / "app/server.py").read_text(),
                             "new-mixed\n")
            self.assertFalse(box.journal.exists())
            self.assertFalse(box.backup.exists())
            self.assertEqual(box.systemctl_calls(), [])

    def test_invalid_journal_fails_loudly_and_touches_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = Sandbox(tmp, phase="bogus-phase")
            result = box.run("recover_at_boot")
            self.assertNotEqual(box.assert_rc, 0)
            self.assertIn("journal is invalid", result.stderr)
            self.assertIn("journalctl -u moory-update-recovery",
                          result.stderr)
            self.assertEqual((box.root / "app/server.py").read_text(),
                             "new-mixed\n")
            self.assertTrue(box.journal.exists())

    def test_missing_backup_fails_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = Sandbox(tmp)
            for path in sorted(box.backup.rglob("*"), reverse=True):
                path.unlink() if path.is_file() else path.rmdir()
            box.backup.rmdir()
            result = box.run("recover_at_boot")
            self.assertNotEqual(box.assert_rc, 0)
            self.assertIn("journal is invalid", result.stderr)
            self.assertEqual((box.root / "app/server.py").read_text(),
                             "new-mixed\n")
            self.assertTrue(box.journal.exists())


class RecoveryLockTests(unittest.TestCase):
    def test_busy_maintenance_lock_leaves_recovery_to_the_update(self):
        # The recovery units are pulled in by the moory restart an
        # update performs mid-flight; the lock holder owns the
        # journal, so recovery must exit 0 without interfering.
        start = UPDATE.index("acquire_maintenance_lock() {")
        end = UPDATE.index("\nacquire_maintenance_lock\n")
        snippet = UPDATE[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "maintenance.lock"
            lock.touch()
            with open(lock, "r+") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                env = dict(os.environ,
                           MOORY_MAINTENANCE_LOCK=str(lock))
                env.pop("MOORY_MAINTENANCE_LOCK_HELD", None)
                result = subprocess.run(
                    ["bash", "-c",
                     'RECOVERY_MODE=boot\n' + snippet
                     + "\nacquire_maintenance_lock\n"],
                    env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("leaving update recovery to it", result.stdout)


class BootRecoveryWiringTests(unittest.TestCase):
    def test_units_are_journal_gated_and_ordered(self):
        for unit in (RECOVERY_UNIT, HEALTH_UNIT):
            self.assertIn(
                "ConditionPathExists=/var/lib/moory/update-journal/journal",
                unit)
            self.assertIn("Type=oneshot", unit)
            # Never enabled on their own: moory.service pulls them
            # in, so there is no enable symlink to go stale.
            self.assertNotIn("[Install]", unit)
        self.assertIn("Before=moory.service moory-test-broker.service",
                      RECOVERY_UNIT)
        self.assertIn(
            "ExecStart=/usr/local/lib/moory/update.sh --recover-at-boot",
            RECOVERY_UNIT)
        self.assertIn("After=moory.service moory-update-recovery.service",
                      HEALTH_UNIT)
        self.assertIn(
            "ExecStart=/usr/local/lib/moory/update.sh --recover-health",
            HEALTH_UNIT)

    def test_service_pulls_recovery_in_without_requiring_it(self):
        self.assertIn(
            "Wants=moory-update-recovery.service "
            "moory-update-recovery-health.service", SERVICE)
        self.assertIn("After=moory-update-recovery.service", SERVICE)
        # A missing/masked recovery unit must never block Moory.
        self.assertNotIn("Requires=moory-update-recovery", SERVICE)

    def test_install_update_uninstall_transfer_manage_the_units(self):
        for unit in ("moory-update-recovery.service",
                     "moory-update-recovery-health.service"):
            self.assertIn(f"systemd/{unit}", INSTALL)
            self.assertIn(f"/etc/systemd/system/{unit}", INSTALL)
            self.assertIn(f'"{unit}"', TRANSFER)
            self.assertIn(unit, UNINSTALL)
            # Update installs them and rollback covers them.
            self.assertIn(f'"$SOURCE/systemd/{unit}"', UPDATE)
            self.assertIn(f"/etc/systemd/system/{unit}", UPDATE)
        # Installed before the daemon-reload that precedes restart.
        self.assertLess(
            UPDATE.index("moory-update-recovery-health.service\" "
                         "/etc/systemd/system/"),
            UPDATE.index("systemctl daemon-reload\nif systemctl "
                         "is-enabled --quiet moory-test-broker"))
        # Neither install nor update enables them.
        for text in (INSTALL, UPDATE):
            self.assertNotIn("enable moory-update-recovery", text)
            self.assertNotIn("enable --now moory-update-recovery", text)


if __name__ == "__main__":
    unittest.main()
