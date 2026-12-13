"""Transfer PR4 tests: freeze/fence/cutover state machine, final delta,
maintenance 503, rollback guard, finish checklist.  Two prefixed fake
servers; systemd actions are no-ops under a prefix by design."""
import os
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_transfer_bundle as tb

transfer = tb.transfer


class FenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        if not shutil.which("age"):
            bindir = base / "bin"; bindir.mkdir()
            for name, body in (("age", tb.FAKE_AGE), ("age-keygen", tb.FAKE_KEYGEN)):
                path = bindir / name
                path.write_text(body); os.chmod(path, 0o755)
            old = os.environ["PATH"]
            os.environ["PATH"] = f"{bindir}:{old}"
            self.addCleanup(os.environ.__setitem__, "PATH", old)
        self.old = tb.make_server(base / "old")
        # skip_clone still verifies Git health, so the destination
        # already holds the clone that flag says was done before.
        self.new = tb.make_server(base / "new")
        site = self.old.p("etc/caddy/conf.d/moory.caddy")
        site.parent.mkdir(parents=True, exist_ok=True)
        site.write_text("https://moory.example.org:443 {\n"
                        "    reverse_proxy 127.0.0.1:8787 {\n    }\n}\n")
        self.daemon = transfer.TransferDaemon(self.old, port=0)
        self.daemon.httpd = ThreadingHTTPServer(("127.0.0.1", 0),
                                                self.daemon.handler_class())
        self.port = self.daemon.httpd.server_address[1]
        threading.Thread(target=self.daemon.httpd.serve_forever,
                         daemon=True).start()
        self.addCleanup(self.daemon.httpd.shutdown)

    def full_transfer(self):
        info = transfer.create_session(self.old)
        token = info["link"].rsplit("/", 1)[1]
        return transfer.receive(self.new, f"http://127.0.0.1:{self.port}",
                                token, skip_install=True, skip_clone=True,
                                wait_dns=False)

    def test_full_cutover_fences_old_and_activates_new(self):
        result = self.full_transfer()
        self.assertTrue(result["active"])
        self.assertEqual(result["manifest"]["kind"], "final")
        self.assertEqual(self.old.transfer_state()["state"], "fenced")
        self.assertEqual(self.new.transfer_state()["state"], "active")
        self.assertEqual(self.old.transfer_state()["epoch"],
                         self.new.transfer_state()["epoch"])
        site = self.old.p("etc/caddy/conf.d/moory.caddy").read_text()
        self.assertIn("503", site)
        self.assertNotIn("reverse_proxy", site)
        # Fenced server refuses to start a new transfer.
        with self.assertRaises(transfer.TransferError):
            transfer.create_session(self.old)

    def test_final_delta_carries_post_staging_writes(self):
        info = transfer.create_session(self.old)
        token = info["link"].rsplit("/", 1)[1]
        transfer.receive(self.new, f"http://127.0.0.1:{self.port}", token,
                         skip_install=True, skip_clone=True, staged_only=True)
        # A write lands on the old server after staging (audit append).
        audit = self.old.p("srv/moory/logs/audit.jsonl")
        audit.write_text(audit.read_text() + '{"event":"late"}\n')
        result = transfer.receive(self.new, f"http://127.0.0.1:{self.port}",
                                  token, skip_install=True, skip_clone=True,
                                  wait_dns=False)
        self.assertTrue(result["active"])
        self.assertIn("late",
                      self.new.p("srv/moory/logs/audit.jsonl").read_text())

    def test_rollback_requires_force_and_restores_site(self):
        self.full_transfer()
        with self.assertRaises(transfer.TransferError):
            transfer.rollback_old(self.old)
        out = transfer.rollback_old(self.old, force=True)
        self.assertEqual(out["state"], "active")
        site = self.old.p("etc/caddy/conf.d/moory.caddy").read_text()
        self.assertIn("reverse_proxy", site)

    def test_finish_checklist(self):
        self.full_transfer()
        out = transfer.finish_new(self.new)
        self.assertTrue(out["ok"], out)
        self.assertEqual(self.new.transfer_state()["state"], "finished")
        self.assertFalse(self.new.p("etc/moory/transfer-age.key").exists())


if __name__ == "__main__":
    unittest.main()
