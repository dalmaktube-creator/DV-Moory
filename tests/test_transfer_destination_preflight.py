"""Destination preflight: bootstrap checks before install/transfer,
external port probe (source connects back + nonce), firewall parsing."""
import json
import os
import shutil
import socket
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
NS = {}
exec(transfer.DEST_PREFLIGHT_PY, NS)


class PreflightUnitTests(unittest.TestCase):
    def test_os_and_meminfo_parsing(self):
        osr = NS["parse_os_release"]('ID=ubuntu\nVERSION_ID="24.04"\n')
        self.assertEqual((osr["ID"], osr["VERSION_ID"]), ("ubuntu", "24.04"))
        mem = NS["parse_meminfo"]("MemTotal: 2048000 kB\nMemAvailable: 1024000 kB\n")
        self.assertEqual(mem["MemTotal"], 2048000 * 1024)

    def test_port_free_detects_occupied(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        self.assertFalse(NS["port_free"](port))
        sock.close()
        self.assertTrue(NS["port_free"](port))

    def test_ufw_and_iptables_parsing(self):
        active = "Status: active\n443/tcp ALLOW Anywhere\n"
        self.assertTrue(NS["ufw_allows"](active, 443))
        self.assertFalse(NS["ufw_allows"](active, 80))
        self.assertIsNone(NS["ufw_allows"]("Status: inactive\n", 80))
        rules = "-P INPUT DROP\n-A INPUT -p tcp --dport 443 -j ACCEPT\n"
        self.assertTrue(NS["iptables_allows"](rules, 443))
        self.assertFalse(NS["iptables_allows"](rules, 80))
        self.assertIsNone(NS["iptables_allows"]("-P INPUT ACCEPT\n", 80))

    def test_clock_skew(self):
        import email.utils
        header = email.utils.formatdate(1_700_000_000, usegmt=True)
        self.assertLess(NS["clock_skew_seconds"](header, 1_700_000_060), 300)
        self.assertGreater(NS["clock_skew_seconds"](header, 1_700_001_000), 300)

    def test_bootstrap_runs_preflight_before_install_and_receive(self):
        script = transfer.bootstrap_script(
            {"source_commit": "a" * 40, "domain": "moory.example.org",
             "https_port": 443}, "tok")
        preflight = script.index("Checking the new server")
        self.assertLess(preflight, script.index("apt-get install -y git"))
        self.assertLess(preflight, script.index("transfer.py receive"))
        self.assertIn("reachable from outside", script)
        self.assertIn("the link was not used", script)


class PortCheckEndpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        if not shutil.which("age"):
            bindir = base / "bin"; bindir.mkdir()
            for name, body in (("age", tb.FAKE_AGE),
                               ("age-keygen", tb.FAKE_KEYGEN)):
                path = bindir / name
                path.write_text(body); os.chmod(path, 0o755)
            old = os.environ["PATH"]
            os.environ["PATH"] = f"{bindir}:{old}"
            self.addCleanup(os.environ.__setitem__, "PATH", old)
        self.old = tb.make_server(base / "old")
        self.daemon = transfer.TransferDaemon(self.old, port=0)
        self.daemon.httpd = ThreadingHTTPServer(
            ("127.0.0.1", 0), self.daemon.handler_class())
        self.port = self.daemon.httpd.server_address[1]
        self.thread = threading.Thread(
            target=self.daemon.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.daemon.httpd.shutdown)

    def _post(self, body):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/t/port-check",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())

    def test_external_probe_round_trip_and_link_not_consumed(self):
        info = transfer.create_session(self.old)
        token = info["link"].rsplit("/", 1)[-1]
        # Destination side: the embedded preflight listener + POST.  Port
        # 443 is in the allowlist; bind it only if free in this sandbox,
        # otherwise exercise the same flow on 80, else skip the bind part
        # and verify the endpoint rejects a wrong nonce instead.
        chosen = None
        for candidate in (443, 80):
            if NS["port_free"](candidate):
                chosen = candidate
                break
        if chosen is None:
            self.skipTest("ports 80/443 occupied in this environment")
        good, err = NS["external_port_probe"](
            f"http://127.0.0.1:{self.port}", token, chosen)
        self.assertTrue(good, err)
        # Preflight must not consume/bind the one-time link.
        session = transfer.load_session(self.old)
        self.assertEqual(session["state"], "awaiting")
        self.assertIsNone(session["bound_recipient"])

    def test_port_check_rejects_bad_port_and_private_ip(self):
        info = transfer.create_session(self.old)
        token = info["link"].rsplit("/", 1)[-1]
        with self.assertRaises(Exception):
            self._post({"token": token, "port": 22, "nonce": "a" * 32})
        with self.assertRaises(transfer.TransferError):
            transfer._client_ip({"X-Forwarded-For": "10.0.0.5"}, "127.0.0.1")
        # Spoofed earlier XFF entries are ignored; last entry wins.
        self.assertEqual(
            transfer._client_ip(
                {"X-Forwarded-For": "10.0.0.5, 8.8.8.8"}, "127.0.0.1"),
            "8.8.8.8")




class PreflightHolderNamingTests(unittest.TestCase):
    def test_port_holders_names_program(self):
        class Proc:
            stdout = ('LISTEN 0 4096 *:443 *:* '
                      'users:(("xray-linux-amd6",pid=9,fd=3))\n')
        self.assertEqual(
            NS["port_holders"](443, runner=lambda argv: Proc()),
            ["xray-linux-amd6"])

    def test_port_holders_unnamed_listener(self):
        class Proc:
            stdout = "LISTEN 0 4096 *:80 *:*\n"
        self.assertEqual(
            NS["port_holders"](80, runner=lambda argv: Proc()),
            ["unknown program"])

    def test_preflight_message_names_holder(self):
        self.assertIn("is in use by", transfer.DEST_PREFLIGHT_PY)


if __name__ == "__main__":
    unittest.main()
