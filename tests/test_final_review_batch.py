"""Final-review batch regressions: PKCE format, corrupt token expiry,
queued-write cancellation, journal cleanup order, maintenance locks,
workflow action pinning, test_job_status annotation."""
import json
import pathlib
import re
import sys
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


class StaticBatchTests(unittest.TestCase):
    def read(self, rel):
        return (ROOT / rel).read_text()

    def test_journal_removed_before_backup(self):
        update = self.read("scripts/update.sh")
        self.assertNotIn('rm -rf "$JOURNAL_BACKUP" "$UPDATE_JOURNAL"', update)
        self.assertNotIn('rm -rf "$BACKUP" "$UPDATE_JOURNAL"', update)
        self.assertIn('rm -f "$UPDATE_JOURNAL"; rm -rf "$JOURNAL_BACKUP"', update)

    def test_uninstall_and_transfer_take_maintenance_lock(self):
        self.assertIn("maintenance.lock", self.read("scripts/uninstall.sh"))
        transfer = self.read("scripts/transfer.py")
        self.assertIn("_maintenance_lock", transfer)
        self.assertIn('"moory-test-broker.service"', transfer)

    def test_workflow_actions_sha_pinned(self):
        for wf in (ROOT / ".github/workflows").glob("*.yml"):
            for line in wf.read_text().splitlines():
                if "uses:" in line and "actions/" in line:
                    self.assertRegex(line, r"@[0-9a-f]{40}\b", f"{wf.name}: {line}")

    def test_test_job_status_readonly_annotation(self):
        server = self.read("src/moory/server.py")
        self.assertIn('name == "test_job_status"', server)

    def test_pkce_format_validated(self):
        oauth = self.read("src/moory/oauth.py")
        self.assertIn(r"[A-Za-z0-9._~-]{43,128}", oauth)
        self.assertIn(r"[A-Za-z0-9_-]{43}", oauth)

    def test_security_docs_cover_pat(self):
        self.assertIn("fine-grained personal access token",
                      self.read("SECURITY.md"))


class IdentityExpiryTests(unittest.TestCase):
    def test_corrupt_expiry_fails_closed(self):
        from moory.identity import IdentityStore
        with tempfile.TemporaryDirectory() as tmp:
            store = IdentityStore(pathlib.Path(tmp) / "identities.json")
            record, token = store.create(
                "agent-a", scopes=["moory:read"], projects=["*"])
            data = json.loads(store.path.read_text())
            rows = data if isinstance(data, list) else data.get("identities", data)
            if isinstance(rows, dict):
                rows = list(rows.values())
            for row in rows:
                if isinstance(row, dict) and row.get("token_id") == record["token_id"]:
                    row["expires_at"] = "not-a-date"
            store.path.write_text(json.dumps(data))
            self.assertIsNone(store.authenticate(token))


if __name__ == "__main__":
    unittest.main()
