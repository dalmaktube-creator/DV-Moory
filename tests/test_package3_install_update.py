"""Package 3: maintenance lock, complete rollback, fresh-install
preflight + health gate, and the full hashed dependency lock."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
BOOTSTRAP = (ROOT / "install.sh").read_text(encoding="utf-8")
INSTALL = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
UPDATE = (ROOT / "scripts/update.sh").read_text(encoding="utf-8")
LAB_UPDATE = (ROOT / "scripts/update-lab.sh").read_text(encoding="utf-8")
LAB_INSTALL = (ROOT / "scripts/install-lab.sh").read_text(encoding="utf-8")
RESTORE = (ROOT / "scripts/restore.sh").read_text(encoding="utf-8")
LOCK = (ROOT / "requirements.lock").read_text(encoding="utf-8")
PYPROJECT = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
CI = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")


class MaintenanceLockTests(unittest.TestCase):
    def test_every_maintenance_entry_takes_the_same_lock(self):
        for name, text in (("bootstrap", BOOTSTRAP),
                           ("install", INSTALL),
                           ("update", UPDATE),
                           ("lab update", LAB_UPDATE),
                           ("lab install", LAB_INSTALL),
                           ("restore", RESTORE)):
            with self.subTest(name=name):
                self.assertIn("acquire_maintenance_lock", text)
                self.assertIn("flock -n 9", text)
                self.assertIn("/var/lib/moory/maintenance.lock", text)
                # /run/lock is not reliably root-writable (sticky,
                # host-owned in containers); option 5 died there.
                self.assertNotIn("/run/lock/", text)
                self.assertIn("MOORY_MAINTENANCE_LOCK_HELD", text)
                self.assertIn(
                    "Another Moory install or update is already running",
                    text)

    def test_lock_is_taken_before_mutation(self):
        self.assertLess(BOOTSTRAP.index("acquire_maintenance_lock\n"),
                        BOOTSTRAP.index("mq_run Download 0 2"))
        self.assertLess(INSTALL.index("acquire_maintenance_lock\n"),
                        INSTALL.index("preflight_install\n"))
        self.assertLess(UPDATE.index("acquire_maintenance_lock\n"),
                        UPDATE.index("BACKUP=$(mktemp"))
        self.assertLess(LAB_UPDATE.index("acquire_maintenance_lock\n"),
                        LAB_UPDATE.index("lab-health.sh\" repair"))

    def test_second_maintenance_process_is_refused(self):
        start = UPDATE.index("# One install/update at a time")
        end = UPDATE.index("acquire_maintenance_lock\n", start)
        snippet = UPDATE[start:end] + "acquire_maintenance_lock\n"
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ,
                       MOORY_MAINTENANCE_LOCK=str(Path(tmp) / "lock"))
            env.pop("MOORY_MAINTENANCE_LOCK_HELD", None)
            first = subprocess.Popen(
                ["bash", "-c", snippet + "sleep 5"], env=env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                time.sleep(0.5)
                second = subprocess.run(
                    ["bash", "-c", snippet], env=env,
                    capture_output=True, text=True, timeout=10)
                self.assertNotEqual(second.returncode, 0)
                self.assertIn("already running", second.stderr)
                # A child of the holder inherits the marker and must
                # not deadlock against its own parent.
                child = subprocess.run(
                    ["bash", "-c", snippet], timeout=10,
                    env=dict(env, MOORY_MAINTENANCE_LOCK_HELD="1"),
                    capture_output=True, text=True)
                self.assertEqual(child.returncode, 0, child.stderr)
            finally:
                first.terminate()
                first.wait(timeout=10)


class CompleteRollbackTests(unittest.TestCase):
    def test_rollback_covers_every_managed_path(self):
        for path in ('"$ROOT/app"', '"$ROOT/venv/.moory-deps"',
                     '"$ROOT/config/projects.json"',
                     "/usr/local/bin/moory",
                     "/usr/local/bin/moory-setup",
                     "/usr/local/bin/moory-configure-caddy",
                     "/usr/local/lib/moory",
                     "/etc/systemd/system/moory.service",
                     "/etc/systemd/system/moory-fetch.service",
                     "/etc/systemd/system/moory-fetch.timer",
                     "/etc/systemd/system/moory-test-broker.service",
                     "/etc/systemd/system/moory-tests.slice",
                     "/etc/systemd/system/moory-update-recovery.service",
                     "/etc/systemd/system/moory-update-recovery-health.service",
                     "/etc/moory/test-execution.json",
                     "/etc/moory/test-resources.json"):
            self.assertIn(path, UPDATE)
        # Absence is restored too: files created by the failed update
        # are removed, not left beside the old runtime.
        self.assertIn('"$BACKUP/$index.absent"', UPDATE)
        self.assertIn('rm -rf "$path"', UPDATE)

    def test_rollback_restores_source_and_proves_health(self):
        self.assertIn("OLD_SOURCE_HEAD", UPDATE)
        self.assertIn("NEW_SOURCE_HEAD", UPDATE)
        self.assertIn('reset --hard "$old_head"', UPDATE)
        # Only a clean tree at exactly the downloaded commit is reset.
        self.assertIn("status --porcelain", UPDATE)
        rollback = UPDATE[UPDATE.index("rollback() {"):]
        self.assertIn("reset_source_if_downloaded", rollback)
        self.assertIn("prove_restored_healthy", rollback)
        self.assertIn('"$HEALTHCHECK" --local', UPDATE)
        self.assertIn(
            "HEALTHCHECK=${MOORY_HEALTHCHECK:-"
            "/usr/local/lib/moory/healthcheck.sh}", UPDATE)
        self.assertIn("Previous version restored and healthy", UPDATE)
        self.assertIn("not proven healthy", UPDATE)


class FreshInstallGateTests(unittest.TestCase):
    def test_preflight_runs_before_apt(self):
        self.assertIn("preflight_install() {", INSTALL)
        self.assertLess(INSTALL.index("preflight_install\n"),
                        INSTALL.index('mq_run Install 0 4 '
                                      '"installing system packages"'))
        for check in ("Install source is incomplete",
                      "At least 1 GiB free disk",
                      "At least 512 MiB RAM",
                      "Local MCP port $PORT is already in use",
                      "Public HTTPS port $HTTPS_PORT is already in use"):
            self.assertIn(check, INSTALL)
        # An existing Caddy may keep the HTTPS port.
        self.assertIn('\'"caddy"\'', INSTALL)

    def test_health_gate_before_manifest(self):
        self.assertIn('mq_bar Install 3 4 "health check"', INSTALL)
        self.assertIn("healthcheck.sh \"${HEALTH_ARGS[@]}\"", INSTALL)
        self.assertLess(INSTALL.index('"health check"'),
                        INSTALL.index("TMP_MANIFEST=$(mktemp"))
        self.assertIn("health check failed; inspect: journalctl",
                      INSTALL)
        # Public health is opt-in so staged installs before DNS
        # cutover pass on local health.
        self.assertIn("HEALTH_ARGS=(--local)", INSTALL)
        self.assertIn("HEALTH_ARGS=(--public)", INSTALL)


class DependencyLockTests(unittest.TestCase):
    def requirements(self):
        logical, pending = [], ""
        for raw in LOCK.splitlines():
            line = raw.strip()
            if not pending and (not line or line.startswith("#")):
                continue
            if line.endswith("\\"):
                pending += line[:-1].strip() + " "
                continue
            logical.append(pending + line)
            pending = ""
        self.assertFalse(pending)
        return logical

    def test_full_transitive_lock_with_hashes(self):
        reqs = self.requirements()
        # Direct deps plus the full transitive closure, not 3 lines.
        self.assertGreaterEqual(len(reqs), 35)
        names = set()
        for req in reqs:
            match = re.fullmatch(
                r"([A-Za-z0-9_.-]+)(?:\[[^]]+])?==[^\s;\\]+"
                r"(?:\s*;\s*.+?)?"
                r"(?:\s+--hash=sha256:[0-9a-f]{64})+", req)
            self.assertIsNotNone(match, req)
            names.add(match.group(1).lower().replace("_", "-"))
        for direct in ("mcp", "pyjwt", "tomli"):
            self.assertIn(direct, names)
        for transitive in ("anyio", "cryptography", "pydantic",
                           "starlette", "uvicorn", "httpx2"):
            self.assertIn(transitive, names)

    def test_install_paths_require_hashes_without_floating_pip(self):
        self.assertIn("pip\" install --require-hashes", INSTALL)
        self.assertIn("pip\" install --require-hashes", UPDATE)
        self.assertEqual(CI.count("pip install --require-hashes"), 2)
        self.assertNotIn("install --upgrade pip", INSTALL)
        self.assertIn('bin/pip" check', INSTALL)
        self.assertIn('bin/pip" check', UPDATE)
        self.assertRegex(PYPROJECT, r'requires = \["setuptools==[0-9.]+"\]')


if __name__ == "__main__":
    unittest.main()
