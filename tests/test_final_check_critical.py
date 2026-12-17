"""Final-check critical fixes: inter-process store races, corrupt
stores, reinstall-over-live refusal, lab lock/unit/venv sync, and
the power-loss update journal."""
import json
import multiprocessing
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src/moory"))
import identity as ident  # noqa: E402
import oauth as oauth_mod  # noqa: E402


def _identity_worker(path, agent):
    store = ident.IdentityStore(Path(path))
    for index in range(5):
        store.create(f"{agent}{index}", scopes=["moory:read"],
                     projects=["*"])


def _oauth_worker(path, client):
    store = oauth_mod.OAuthStore(Path(path))

    def add(data):
        data["clients"][client] = {"client_id": client}
    for _ in range(5):
        store.mutate(add)


class StoreRaceTests(unittest.TestCase):
    def test_concurrent_identity_creates_lose_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "identities.json"
            procs = [multiprocessing.Process(
                target=_identity_worker, args=(str(path), f"agent{n}"))
                for n in range(6)]
            for proc in procs:
                proc.start()
            for proc in procs:
                proc.join(30)
                self.assertEqual(proc.exitcode, 0)
            records = ident.IdentityStore(path).records()
            self.assertEqual(len(records), 30)
            self.assertEqual(len({r["token_id"] for r in records}), 30)
            # No fixed-name temp file is left behind, and the lock
            # file is group-accessible for the service user.
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])
            lock = Path(str(path) + ".lock")
            self.assertTrue(lock.exists())
            self.assertEqual(lock.stat().st_mode & 0o777, 0o660)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_concurrent_oauth_mutates_lose_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oauth.json"
            procs = [multiprocessing.Process(
                target=_oauth_worker, args=(str(path), f"client{n}"))
                for n in range(6)]
            for proc in procs:
                proc.start()
            for proc in procs:
                proc.join(30)
                self.assertEqual(proc.exitcode, 0)
            data = oauth_mod.OAuthStore(path).read()
            self.assertEqual(len(data["clients"]), 6)


class CorruptStoreTests(unittest.TestCase):
    def test_corrupt_identity_is_never_cemented_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "identities.json"
            store = ident.IdentityStore(path)
            _, token = store.create("muse", scopes=["moory:read"],
                                    projects=["*"])
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ident.StoreCorruptError):
                store.create("other", scopes=["moory:read"], projects=["*"])
            with self.assertRaises(ident.StoreCorruptError):
                store.records()
            # The corrupt file is preserved for inspection, and auth
            # fails loudly (stderr) without raising into the legacy path.
            self.assertEqual(path.read_text(encoding="utf-8"), "{not json")
            self.assertIsNone(store.authenticate(token))
            self.assertEqual(
                ident.main(["--store", str(path), "list"]), 1)
            self.assertEqual(path.read_text(encoding="utf-8"), "{not json")

    def test_wrong_shape_identity_is_corrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "identities.json"
            path.write_text(json.dumps({"identities": "nope"}))
            with self.assertRaises(ident.StoreCorruptError):
                ident.IdentityStore(path).records()

    def test_corrupt_oauth_is_never_cemented_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oauth.json"
            store = oauth_mod.OAuthStore(path)
            store.mutate(lambda data: data["clients"].update(
                {"c1": {"client_id": "c1"}}))
            path.write_text("[1,2", encoding="utf-8")
            with self.assertRaises(ident.StoreCorruptError):
                store.mutate(lambda data: None)
            with self.assertRaises(ident.StoreCorruptError):
                store.read()
            self.assertEqual(path.read_text(encoding="utf-8"), "[1,2")
            self.assertIsNone(
                store.authenticate_access("moory_oauth_x_y", ""))
            self.assertEqual(
                oauth_mod.main(["--store", str(path), "list-clients"]), 1)

    def test_missing_store_still_starts_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oauth.json"
            data = oauth_mod.OAuthStore(path).read()
            self.assertEqual(data["clients"], {})
            self.assertEqual(
                ident.IdentityStore(Path(tmp) / "id.json").records(), [])


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


class ScriptWiringTests(unittest.TestCase):
    def test_lab_install_and_restore_take_maintenance_lock(self):
        for path in ("scripts/install-lab.sh", "scripts/restore.sh"):
            text = read(path)
            with self.subTest(path=path):
                self.assertIn("acquire_maintenance_lock", text)
                self.assertIn("flock -n 9", text)
                self.assertIn("/var/lib/moory/maintenance.lock", text)
                self.assertIn("MOORY_MAINTENANCE_LOCK_HELD", text)
        install_lab = read("scripts/install-lab.sh")
        self.assertLess(install_lab.index("acquire_maintenance_lock\n"),
                        install_lab.index("PRESERVE="))
        restore = read("scripts/restore.sh")
        self.assertLess(restore.index("acquire_maintenance_lock\n"),
                        restore.index("INSTALL_CONFIG="))

    def test_reinstall_over_live_service_refused_before_apt(self):
        for path in ("install.sh", "scripts/install.sh"):
            text = read(path)
            with self.subTest(path=path):
                self.assertIn("refuse_active_reinstall", text)
                self.assertIn("sudo moory update", text)
                self.assertIn("systemctl is-active --quiet moory.service",
                              text)
        install = read("scripts/install.sh")
        self.assertLess(install.index("refuse_active_reinstall\n"),
                        install.index('mq_run Install 0 4'))
        bootstrap = read("install.sh")
        self.assertLess(bootstrap.index("refuse_active_reinstall\n"),
                        bootstrap.index("mq_run Download 0 2"))

    def test_refuse_function_behaviour(self):
        text = read("scripts/install.sh")
        start = text.index("refuse_active_reinstall() {")
        end = text.index("refuse_active_reinstall\n", start)
        snippet = text[start:end] + "refuse_active_reinstall\n"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "etc/moory").mkdir(parents=True)
            (base / "etc/systemd/system").mkdir(parents=True)
            (base / "etc/moory/install.env").write_text("MOORY_ROOT=/srv/moory\n")
            (base / "etc/systemd/system/moory.service").write_text("[Unit]\n")
            bindir = base / "bin"
            bindir.mkdir()
            fake = bindir / "systemctl"
            snippet = snippet.replace("/etc/", f"{base}/etc/")
            env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}")
            fake.write_text("#!/bin/sh\nexit 0\n")
            fake.chmod(0o755)
            active = subprocess.run(["bash", "-c", snippet], env=env,
                                    capture_output=True, text=True)
            self.assertEqual(active.returncode, 1)
            self.assertIn("already installed and running", active.stderr)
            fake.write_text("#!/bin/sh\nexit 3\n")
            inactive = subprocess.run(["bash", "-c", snippet], env=env,
                                      capture_output=True, text=True)
            self.assertEqual(inactive.returncode, 0, inactive.stderr)

    def test_update_lab_syncs_units_and_venv_without_version_gate(self):
        text = read("scripts/update-lab.sh")
        # No hard-coded SDK version that a lock bump breaks forever.
        self.assertNotIn("VERSION == 2.1.1", text)
        self.assertNotIn("manual update required' >&2; exit 1; }\nSTAGE",
                         text)
        # Venv follows requirements.lock (stamp reuse or staged rebuild).
        self.assertIn('pip" install --require-hashes -r '
                      '"$SOURCE/requirements.lock"', text)
        self.assertIn("$BASE/venv/.moory-deps", text)
        self.assertIn('"$NEXT_VENV/.moory-deps"', text)
        # Units refreshed from source with the installed domain kept.
        self.assertIn("systemd/lab/moory-lab-mcp.service", text)
        self.assertIn("systemd/lab/moory-lab-gateway.service", text)
        self.assertIn("--public-domain", text)
        self.assertIn("systemctl daemon-reload", text)
        # Rollback covers code, venv and units.
        rollback = text[text.index("rollback() {"):text.index("on_interrupt")]
        self.assertIn('mv "$BACKUP/moory" "$BASE/app/moory"', rollback)
        self.assertIn('mv "$BACKUP/venv" "$BASE/venv"', rollback)
        self.assertIn("/etc/systemd/system/$unit", rollback)
        # Interrupted-swap recovery for app/venv.
        self.assertIn("Recovered lab code from interrupted update", text)
        install_lab = read("scripts/install-lab.sh")
        self.assertIn("--require-hashes", install_lab)
        self.assertIn('"$STAGE/venv/.moory-deps"', install_lab)

    def test_update_journal_wiring(self):
        text = read("scripts/update.sh")
        self.assertIn("write_journal prepared", text)
        self.assertIn("write_journal downloaded", text)
        self.assertIn("write_journal venv-swapping", text)
        self.assertIn("write_journal committed", text)
        # Recovery runs before the new backup is taken, so a mixed
        # state is never backed up as the previous version.
        self.assertLess(text.index("recover_interrupted_update\n"),
                        text.index("BACKUP=$(mktemp"))
        self.assertLess(text.index("write_journal prepared"),
                        text.index('git -C "$SOURCE" fetch'))
        self.assertIn("cleanup_orphan_backups", text)
        self.assertIn("/root/moory-update-backup.*", text)
        # Failed rollback keeps the journal for the next run.
        fail = text[text.index("fail_update() {"):]
        self.assertIn('rm -f "$UPDATE_JOURNAL"; rm -rf "$BACKUP"', fail)
        self.assertIn("next update retries recovery", fail)


class JournalRecoveryTests(unittest.TestCase):
    def test_recovery_restores_mixed_state_and_cleans_orphans(self):
        text = read("scripts/update.sh")
        start = text.index("# --- Power-loss journal")
        end = text.index("recover_interrupted_update\ncleanup_orphan_backups")
        functions = text[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "srv/moory"
            (root / "app").mkdir(parents=True)
            (root / "app/server.py").write_text("new-mixed\n")
            (root / "venv").mkdir()
            (root / "venv/marker").write_text("new\n")
            previous = root / ".venv-previous"
            previous.mkdir()
            (previous / "marker").write_text("old\n")
            backup = base / "root/moory-update-backup.ABC123"
            (backup / "0").mkdir(parents=True)
            (backup / "0/server.py").write_text("old\n")
            orphan = base / "root/moory-update-backup.ORPHAN"
            orphan.mkdir(parents=True)
            (orphan / "junk").write_text("x")
            journal_dir = base / "var/lib/moory/update-journal"
            journal_dir.mkdir(parents=True)
            journal = journal_dir / "journal"
            journal.write_text(
                "phase=venv-swapping\n"
                f"backup={backup}\n"
                f"root={root}\n"
                "old_head=\nnew_head=\nvenv_swapped=1\n")
            script = f"""
ROOT={root}
SOURCE={base}/source
PREVIOUS_VENV=$ROOT/.venv-previous
BACKUP=""
OLD_SOURCE_HEAD=""
NEW_SOURCE_HEAD=""
VENV_SWAPPED=0
MANAGED_PATHS=("$ROOT/app")
say() {{ printf '%s\\n' "$*"; }}
{functions}
prove_restored_healthy() {{ return 0; }}
recover_interrupted_update
cleanup_orphan_backups
"""
            # Point the absolute backup/journal locations at the sandbox.
            script = script.replace("/root/moory-update-backup",
                                    f"{base}/root/moory-update-backup")
            env = dict(os.environ, MOORY_UPDATE_JOURNAL=str(journal))
            result = subprocess.run(["bash", "-c", script], env=env,
                                    capture_output=True, text=True,
                                    timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "app/server.py").read_text(), "old\n")
            self.assertEqual((root / "venv/marker").read_text(), "old\n")
            self.assertFalse(journal.exists())
            self.assertFalse(backup.exists())
            self.assertFalse(orphan.exists())


if __name__ == "__main__":
    unittest.main()
