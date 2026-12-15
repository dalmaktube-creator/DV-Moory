"""Lab queue ownership/health regression.

After the real transfer queue.sqlite stayed root:root 660, the lab
service (group moory-lab) could not open it and crash-looped while
momentary is-active checks passed. Repair must fix ownership after
the lab users/group exist, and health must prove the DB opens as
each service user/group and the units stay up (NRestarts unchanged).
"""
import grp
import os
import pwd
import sqlite3
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/lab-health.sh"
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name


class LabHealthTests(unittest.TestCase):
    def setUp(self):
        # The Moory test sandbox forbids setgid chmod; lab-health
        # legitimately requires mode 2770, so these tests cannot
        # run there. CI (no such restriction) runs them in full.
        probe = tempfile.mkdtemp()
        try:
            os.chmod(probe, 0o2770)
            if stat.S_IMODE(os.stat(probe).st_mode) != 0o2770:
                self.skipTest("setgid chmod not permitted in this environment")
        except OSError:
            self.skipTest("setgid chmod not permitted in this environment")
        finally:
            os.rmdir(probe)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.state = self.base / "state"
        self.state.mkdir()
        self.db = self.state / "queue.sqlite"
        con = sqlite3.connect(self.db)
        con.execute("CREATE TABLE t (x INTEGER)")
        con.commit(); con.close()
        for suffix in ("-wal", "-shm"):
            Path(str(self.db) + suffix).write_bytes(b"x")
        self.env = dict(
            os.environ,
            MOORY_LAB_STATE_DIR=str(self.state),
            MOORY_LAB_GROUP=GROUP,
            MOORY_LAB_OWNER=USER,
            MOORY_LAB_API_USER=USER,
            MOORY_LAB_GW_USER=USER,
        )

    def run_script(self, *args, env=None):
        return subprocess.run(
            ["bash", str(SCRIPT), *args], env=env or self.env,
            capture_output=True, text=True, timeout=60)

    def fake_systemctl(self, crash_loop=False):
        bindir = self.base / "bin"; bindir.mkdir(exist_ok=True)
        counter = self.base / "restarts"
        counter.write_text("0")
        fake = bindir / "systemctl"
        fake.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ $1 == is-active ]]; then exit 0; fi\n"
            "if [[ $1 == show ]]; then\n"
            "  case \" $* \" in\n"
            "    *' MainPID '*) echo 4242 ;;\n"
            f"    *' NRestarts '*) n=$(cat {counter}); echo $n; "
            + (f"echo $((n+1)) > {counter} ;;\n" if crash_loop
               else ";;\n")
            + "  esac\nfi\n")
        fake.chmod(0o755)
        return dict(self.env, MOORY_LAB_SYSTEMCTL=str(fake))

    def test_repair_fixes_dir_queue_wal_shm_modes(self):
        os.chmod(self.state, 0o700)
        for suffix in ("", "-wal", "-shm"):
            os.chmod(str(self.db) + suffix, 0o600)
        result = self.run_script("repair", "--require-db")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o2770)
        for suffix in ("", "-wal", "-shm"):
            path = Path(str(self.db) + suffix)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o660)
            self.assertEqual(grp.getgrgid(path.stat().st_gid).gr_name, GROUP)

    def test_repair_refuses_symlinked_queue(self):
        self.db.unlink()
        target = self.base / "elsewhere.sqlite"
        target.write_bytes(b"x")
        self.db.symlink_to(target)
        result = self.run_script("repair", "--require-db")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a regular file", result.stderr)

    def test_repair_require_db_missing_queue_fails(self):
        self.db.unlink()
        result = self.run_script("repair", "--require-db")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing", result.stderr)

    def test_check_proves_db_opens_and_services_stable(self):
        self.run_script("repair", "--require-db")
        result = self.run_script(
            "check", "--stability-seconds", "1",
            env=self.fake_systemctl())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("NRestarts unchanged", result.stdout)

    def test_check_catches_crash_loop_via_nrestarts(self):
        self.run_script("repair", "--require-db")
        result = self.run_script(
            "check", "--stability-seconds", "1",
            env=self.fake_systemctl(crash_loop=True))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not stable", result.stderr)
        self.assertIn("crash-loop", result.stderr)

    def test_check_fails_when_db_not_group_accessible(self):
        self.run_script("repair", "--require-db")
        os.chmod(self.db, 0o600)  # root:root 660 equivalent for group
        result = self.run_script(
            "check", "--quick", "--no-services")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("mode is 600", result.stderr)


class WiringTests(unittest.TestCase):
    def read(self, path):
        return (ROOT / path).read_text(encoding="utf-8")

    def test_install_lab_repairs_before_enable_and_gates(self):
        script = self.read("scripts/install-lab.sh")
        self.assertIn("lab-health.sh\" repair --require-db", script)
        self.assertLess(script.index("repair --require-db"),
                        script.index("systemctl enable --now"))
        self.assertIn("lab-health.sh\" check", script)
        self.assertIn("systemctl disable --now", script)
        self.assertNotIn("is-active --quiet moory-lab", script)

    def test_update_lab_repairs_and_gates_on_stability(self):
        script = self.read("scripts/update-lab.sh")
        self.assertIn("lab-health.sh\" repair --require-db", script)
        self.assertIn("lab-health.sh\" check", script)
        self.assertNotIn("is-active --quiet moory-lab", script)
        # Interrupt safety mirrors update.sh: INT/TERM trapped and
        # the swap flag set before the first mv, so Ctrl-C between
        # the moves restores the old code instead of leaving
        # app/moory missing.
        self.assertIn("trap on_interrupt INT TERM", script)
        self.assertLess(script.index("SWAPPED=1"),
                        script.index('mv "$BASE/app/moory" "$BACKUP/moory"'))
        self.assertIn("[[ -d $BACKUP/moory ]]", script)
        # check_stat compares numeric ids like repair(), so a
        # name mismatch for the same uid/gid cannot fail check
        # right after repair passed.
        health = self.read("scripts/lab-health.sh")
        self.assertIn("stat -c '%a %u %g'", health)
        self.assertNotIn("stat -c '%a %U %G'", health)

    def test_healthcheck_self_heals_and_reports_lab(self):
        script = self.read("scripts/healthcheck.sh")
        self.assertIn("lab-health.sh repair-and-check --quick --no-services",
                      script)
        self.assertIn("lab sidecar is not healthy", script)

    def test_install_and_update_ship_lab_health(self):
        for path in ("scripts/install.sh", "scripts/update.sh"):
            self.assertIn("scripts/lab-health.sh\" "
                          "/usr/local/lib/moory/lab-health.sh",
                          self.read(path), path)

    def test_transfer_finish_gates_on_lab_health(self):
        script = self.read("scripts/transfer.py")
        self.assertIn('checks["lab_health"]', script)
        self.assertIn('("var/lib/moory-lab", 0o2770)', script)
        self.assertIn('grp.getgrnam("moory-lab")', script)

    def test_update_reports_lab_not_healthy_loudly(self):
        self.assertIn("lab sidecar is NOT healthy",
                      self.read("scripts/update.sh"))


if __name__ == "__main__":
    unittest.main()
