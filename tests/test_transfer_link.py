"""Transfer PR3 tests: one-time link session, daemon hello, staged
receive, recipient binding, expiry, Caddy route, bootstrap script."""
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_transfer_bundle as tb

transfer = tb.transfer


class LinkTests(unittest.TestCase):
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
        self.thread = threading.Thread(target=self.daemon.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.addCleanup(self.daemon.httpd.shutdown)

    def test_link_hello_receive_end_to_end_staged(self):
        info = transfer.create_session(self.old)
        self.assertIn("/t/", info["link"])
        self.assertEqual(len(info["link"].rsplit("/", 1)[1]), 24)
        self.assertTrue(info["command"].startswith("curl -fsSL https://"))
        token = info["link"].rsplit("/", 1)[1]
        # Bootstrap script pins the exact commit and carries the token once.
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/t/{token}") as resp:
            script = resp.read().decode()
        self.assertIn("a" * 40, script)
        self.assertIn("transfer.py receive", script)
        # Staged receive: trial decrypt, apply, old stays primary.
        result = transfer.receive(self.new, f"http://127.0.0.1:{self.port}",
                                  token, skip_install=True, skip_clone=True,
                                  staged_only=True)
        self.assertEqual(result["manifest"]["epoch"], info["epoch"])
        self.assertEqual(self.new.transfer_state()["state"], "staging")
        self.assertTrue(self.new.p("srv/moory/state/oauth.json").is_file())
        session = transfer.load_session(self.old)
        self.assertEqual(session["state"], "staged-sent")
        self.assertEqual(session["bound_recipient"], result["recipient"])

    def test_wrong_token_and_recipient_binding(self):
        info = transfer.create_session(self.old)
        token = info["link"].rsplit("/", 1)[1]
        with self.assertRaises(transfer.TransferError):
            transfer.check_session(self.old, "wrong-token")
        transfer.check_session(self.old, token, "age1" + "q" * 58)
        with self.assertRaises(transfer.TransferError):
            transfer.check_session(self.old, token, "age1" + "z" * 58)

    def test_dirty_stops_link_creation_by_default(self):
        dirty = tb.make_server(Path(self.tmp.name) / "dirty", dirty=True)
        with self.assertRaises(transfer.TransferError):
            transfer.create_session(dirty)
        info = transfer.create_session(dirty, allow_dirty=True)
        self.assertEqual(info["attention"], ["demo"])

    def test_expired_link_is_refused(self):
        info = transfer.create_session(self.old, ttl=-1)
        token = info["link"].rsplit("/", 1)[1]
        with self.assertRaises(transfer.TransferError):
            transfer.check_session(self.old, token)

    def test_caddy_route_add_and_remove(self):
        transfer.caddy_route(self.old, add=True)
        text = self.old.p("etc/caddy/conf.d/moory.caddy").read_text()
        self.assertIn("handle_path /t/*", text)
        self.assertLess(text.index("/t/"),
                        text.index("reverse_proxy 127.0.0.1:8787"))
        transfer.caddy_route(self.old, add=True)  # idempotent
        self.assertEqual(text.count("/t/"),
                         self.old.p("etc/caddy/conf.d/moory.caddy")
                         .read_text().count("/t/"))
        transfer.caddy_route(self.old, add=False)
        self.assertNotIn("handle_path /t/",
                         self.old.p("etc/caddy/conf.d/moory.caddy").read_text())

    def test_caddy_route_caddy_fmt_tab_shape(self):
        # Regression: configure-caddy.sh runs `caddy fmt --overwrite`,
        # which rewrites the managed site with tab indentation; the
        # route insert must accept that real on-server shape.
        site = self.old.p("etc/caddy/conf.d/moory.caddy")
        original = ("https://moory.example.org:443 {\n"
                    "\trequest_body {\n\t\tmax_size 1MB\n\t}\n"
                    "\treverse_proxy 127.0.0.1:8787 {\n"
                    "\t\theader_up Host 127.0.0.1:8787\n\t}\n}\n")
        site.write_text(original)
        transfer.caddy_route(self.old, add=True)
        text = site.read_text()
        self.assertIn("\thandle_path /t/* {", text)
        self.assertLess(text.index("/t/"),
                        text.index("reverse_proxy 127.0.0.1:8787"))
        transfer.caddy_route(self.old, add=False)
        self.assertEqual(site.read_text(), original)

    def test_caddy_route_unknown_shape_refused(self):
        site = self.old.p("etc/caddy/conf.d/moory.caddy")
        site.write_text("https://moory.example.org:443 {\n"
                        "\trespond \"hi\" 200\n}\n")
        with self.assertRaises(transfer.TransferError):
            transfer.caddy_route(self.old, add=True)

    def test_route_verified_before_command_is_shown(self):
        # Regression: the owner ran the short command and got a
        # 404 -- the route was in the Caddy file but not live
        # (failed/stale reload swallowed, stale daemon unit), and
        # create-link printed the command without checking.
        source = Path(transfer.__file__).read_text(encoding="utf-8")
        self.assertIn("verify_transfer_route(layout, info[\"domain\"]",
                      source)
        self.assertIn('runner(["systemctl", "reload", "caddy"])', source)
        self.assertIn("_cleanup_failed_link(layout)", source)
        self.assertIn("expected_sha=_daemon_code_sha()", source)
        self.assertNotIn(
            'run(["systemctl", "reload", "caddy"], check=False)\n'
            '            # Daemon', source)
        self.assertIn('"systemctl", "stop", "moory-transfer"', source)

    def test_ensure_age_installs_when_missing(self):
        # Regression: source server without age printed a transfer
        # command that only failed at /hello on the new server.
        present = {"apt-get": "/usr/bin/apt-get"}
        calls = []
        def which(name):
            return present.get(name)
        def runner(cmd, **kwargs):
            calls.append(cmd)
            if cmd[:2] == ["apt-get", "install"]:
                present["age"] = "/usr/bin/age"
                present["age-keygen"] = "/usr/bin/age-keygen"
        self.assertTrue(transfer.ensure_age(
            which=which, runner=runner, euid=0))
        self.assertEqual([c[1] for c in calls], ["update", "install"])
        self.assertIn("age", calls[1])
        # Already present: no apt at all.
        calls.clear()
        self.assertFalse(transfer.ensure_age(
            which=which, runner=runner, euid=0))
        self.assertEqual(calls, [])

    def test_ensure_age_stops_clearly_before_any_command(self):
        with self.assertRaisesRegex(transfer.TransferError,
                                    "No command was created"):
            transfer.ensure_age(which=lambda name: None, euid=1000)
        source = Path(transfer.__file__).read_text(encoding="utf-8")
        self.assertIn("ensure_age(layout)", source)

    def test_verify_route_raises_when_daemon_down(self):
        layout = transfer.Layout(prefix="/")
        old_port = transfer.TRANSFER_PORT
        transfer.TRANSFER_PORT = 1  # nothing listens there
        self.addCleanup(setattr, transfer, "TRANSFER_PORT", old_port)
        with self.assertRaises(transfer.TransferError):
            transfer.verify_transfer_route(
                layout, "moory.example.org", 443, timeout=1.0)




class FinalAuditRouteTests(unittest.TestCase):
    """Final transfer audit, category 1: no remaining /t/ 404 path."""

    def setUp(self):
        LinkTests.setUp(self)

    def test_expired_link_bootstrap_explains_in_shell(self):
        # curl -fsSL hides HTTP error bodies; the owner used to see
        # only "curl: (22) ... 403" for an expired/used link.
        info = transfer.create_session(self.old, ttl=-1)
        token = info["link"].rsplit("/", 1)[1]
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/t/{token}") as resp:
            script = resp.read().decode()
        self.assertIn("transfer link expired", script)
        self.assertIn("Create a new transfer link", script)
        self.assertIn("exit 1", script)

    def test_used_link_is_refused_clearly(self):
        info = transfer.create_session(self.old)
        token = info["link"].rsplit("/", 1)[1]
        session = transfer.load_session(self.old)
        session["state"] = "fenced"
        transfer.save_session(self.old, session)
        with self.assertRaisesRegex(transfer.TransferError,
                                    "already used"):
            transfer.check_session(self.old, token)
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/t/{token}") as resp:
            self.assertIn("already used", resp.read().decode())

    def test_binding_extends_session_past_staged_install(self):
        # Staged install/clones can outlast the 30-minute link window;
        # /ready must not then die as "expired" mid-transfer.
        import time as _time
        info = transfer.create_session(self.old, ttl=60)
        token = info["link"].rsplit("/", 1)[1]
        before = transfer.load_session(self.old)["expires_at"]
        transfer.check_session(self.old, token, "age1" + "q" * 58)
        after = transfer.load_session(self.old)["expires_at"]
        self.assertGreaterEqual(
            after, int(_time.time()) + transfer.BOUND_SESSION_TTL - 5)
        self.assertGreater(after, before)

    def test_caddy_reload_failure_restores_previous_site(self):
        site = self.old.p("etc/caddy/conf.d/moory.caddy")
        original = site.read_text()
        calls = []
        def runner(cmd, **kwargs):
            calls.append(cmd)
            if cmd[:2] == ["systemctl", "reload"] and len(calls) <= 2:
                raise transfer.TransferError("reload boom")
        with self.assertRaisesRegex(transfer.TransferError,
                                    "previous Caddy site was restored"):
            transfer.caddy_route(self.old, add=True, runner=runner)
        self.assertEqual(site.read_text(), original)
        self.assertNotIn("handle_path /t/*", site.read_text())

    def test_stale_daemon_is_detected_by_code_hash(self):
        ok, reason = transfer._daemon_status_ok(
            {"epoch": 3, "daemon_sha": "old"},
            expected_epoch=3, expected_sha="new")
        self.assertFalse(ok)
        self.assertIn("stale transfer daemon", reason)
        ok, _ = transfer._daemon_status_ok(
            {"epoch": 3, "daemon_sha": "new"},
            expected_epoch=3, expected_sha="new")
        self.assertTrue(ok)
        ok, reason = transfer._daemon_status_ok(
            {"epoch": 2, "daemon_sha": "new"},
            expected_epoch=3, expected_sha="new")
        self.assertFalse(ok)

    def test_failed_link_cleanup_removes_session_and_route(self):
        transfer.create_session(self.old)
        transfer.caddy_route(self.old, add=True)
        transfer._cleanup_failed_link(self.old)
        self.assertFalse(self.old.session_file.is_file())
        text = self.old.p("etc/caddy/conf.d/moory.caddy").read_text()
        self.assertNotIn("handle_path /t/*", text)



class FinalAuditAgeTests(unittest.TestCase):
    """Final transfer audit, category 2: age guaranteed everywhere."""

    def test_age_checked_before_link_questions_and_command(self):
        source = Path(transfer.__file__).read_text(encoding="utf-8")
        create_link = source[source.index('args.command == "create-link"'):]
        self.assertLess(create_link.index("ensure_age(layout)"),
                        create_link.index("ttl_gate("))
        self.assertLess(create_link.index("ensure_age(layout)"),
                        create_link.index("create_session("))
        # Install failure message already promises no command exists.
        self.assertIn("No command was created", source)

    def test_bootstrap_and_installers_verify_both_binaries(self):
        root = Path(transfer.__file__).resolve().parent.parent
        for rel in ("install.sh", "scripts/install.sh",
                    "scripts/update.sh"):
            text = (root / rel).read_text(encoding="utf-8")
            self.assertIn("command -v age", text, rel)
            self.assertIn("command -v age-keygen", text, rel)
        session = {"source_commit": "a" * 40, "domain": "moory.example.org",
                   "https_port": 443}
        script = transfer.bootstrap_script(session, "tok")
        self.assertIn("command -v age-keygen", script)
        # Verified inside download_packages, before fetch/receive.
        self.assertLess(script.index("command -v age-keygen"),
                        script.index("transfer.py receive"))

    def test_receive_refuses_before_hello_without_age(self):
        import unittest.mock as mock
        layout = transfer.Layout(prefix="/nonexistent-moory-test")
        with mock.patch.object(transfer.shutil, "which",
                               return_value=None):
            with self.assertRaisesRegex(transfer.TransferError,
                                        "link was not used"):
                transfer.receive(layout, "https://moory.example.org",
                                 "tok")



class FinalAuditOwnerMessageTests(unittest.TestCase):
    """Final audit, category 4: no manual/wait/guess step remains."""

    def setUp(self):
        LinkTests.setUp(self)

    def test_status_says_next_step_for_each_state(self):
        st = transfer.transfer_status(self.old)
        self.assertIn("Create link", st["next"])
        transfer.create_session(self.old)
        st = transfer.transfer_status(self.old)
        self.assertIn("NEW server", st["next"])
        self.assertIn("Do not change DNS", st["next"])
        self.assertGreater(st["expires_in_minutes"], 0)
        session = transfer.load_session(self.old)
        session["expires_at"] = 1
        transfer.save_session(self.old, session)
        st = transfer.transfer_status(self.old)
        self.assertIn("expired", st["summary"])
        self.assertIn("Create a new link", st["next"])
        session["state"] = "staged-sent"
        session["expires_at"] = 9999999999
        transfer.save_session(self.old, session)
        st = transfer.transfer_status(self.old)
        self.assertIn("Wait", st["next"])
        # No secrets in status output.
        self.assertNotIn("token_hash", json.dumps(st))

    def test_status_fenced_and_cert_pending(self):
        self.old.write_transfer_state(
            {"state": "fenced", "epoch": 2, "domain": "moory.example.org",
             "rollback_until": 9999999999})
        st = transfer.transfer_status(self.old)
        self.assertIn("only DNS", st["next"])
        self.new.write_transfer_state(
            {"state": "active", "epoch": 2,
             "domain": "moory.example.org",
             "cert_pending": {"domain": "moory.example.org"}})
        st = transfer.transfer_status(self.new)
        self.assertIn("ONE step is yours", st["next"])
        self.assertIn("finish", st["next"])

    def test_dns_instructions_never_leave_ip_to_guess(self):
        manifest = {"domain": "moory.example.org", "lab": {}}
        text = transfer.dns_instructions(manifest, new_ip="")
        self.assertIn("ONE MANUAL STEP LEFT: change DNS", text)
        self.assertIn("curl -4 https://api4.ipify.org", text)
        text = transfer.dns_instructions(manifest, new_ip="203.0.113.9")
        self.assertIn("203.0.113.9", text)

    def test_finish_cli_is_human_and_fails_loudly(self):
        import contextlib
        import io
        import unittest.mock as mock
        buf = io.StringIO()
        with mock.patch.object(transfer, "Layout",
                               return_value=self.new):
            with contextlib.redirect_stdout(buf):
                rc = transfer.main(["finish"])
        out = buf.getvalue()
        self.assertEqual(rc, 1)  # not finished: never report success
        self.assertIn("checklist", out)
        self.assertIn("Next:", out)
        self.assertNotIn("token_hash", out)

if __name__ == "__main__":
    unittest.main()
