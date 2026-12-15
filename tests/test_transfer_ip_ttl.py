"""Transfer IP-pinned bootstrap + DNS TTL gate tests.

Owner requirement: the transfer must not depend on the operator
knowing DNS order.  The bootstrap connects to the source server's IP
with the certificate pinned in the command (so moving DNS early only
drops MCP access, never the transfer), Moory checks TTL itself before
creating a link and guides in Persian, and the new server finally
says exactly which IP to put in DNS.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_transfer_bundle as tb

transfer = tb.transfer


class IpTtlTests(unittest.TestCase):
    def test_explicit_ip_global_or_documentation_only(self):
        # Double-check: checking is_private let CGNAT through
        # (100.64.0.0/10 is neither private nor global).
        for good in ("8.8.8.8", "203.0.113.7", "192.0.2.9",
                     "198.51.100.9", "2001:db8::7", "2606:4700:4700::1111"):
            self.assertEqual(transfer._explicit_ip(good), good, good)
        for bad in ("100.64.1.1", "192.168.1.1", "10.0.0.1",
                    "172.16.0.1", "127.0.0.1", "169.254.1.1",
                    "198.18.1.1", "240.0.0.1", "255.255.255.255",
                    "::1", "fe80::1", "fd00::1", "not-an-ip", ""):
            self.assertEqual(transfer._explicit_ip(bad), "", bad)
        # is_global alone accepts these non-unicast / embedded
        # non-global forms; none can be a reachable endpoint.
        for bad in ("224.0.0.1", "239.255.255.250", "ff02::1",
                    "::ffff:100.64.1.1", "::ffff:192.168.1.1",
                    "64:ff9b::192.168.1.1", "64:ff9b::100.64.1.1",
                    "2606:4700:4700::1111%eth0"):
            self.assertEqual(transfer._explicit_ip(bad), "", bad)
            self.assertEqual(transfer._global_ip(bad), "", bad)
        # Fourth check: deprecated/embedded/special IPv6 forms that
        # is_global accepts are never a reachable public endpoint.
        for bad in ("::a00:1", "::ffff:0:a00:1", "fec0::1",
                    "5f00::1", "2001:20::1"):
            self.assertEqual(transfer._explicit_ip(bad), "", bad)
            self.assertEqual(transfer._global_ip(bad), "", bad)
        # 3fff::/20 is documentation space: explicit-only, like
        # 2001:db8::/32, never accepted from echo/interface.
        self.assertEqual(transfer._explicit_ip("3fff::7"), "3fff::7")
        self.assertEqual(transfer._global_ip("3fff::7"), "")

    def test_bootstrap_command_pins_ip_and_certificate(self):
        cmd = transfer.bootstrap_command(
            "moory.example.org", 443, "tok", "203.0.113.7", "abc123=")
        self.assertIn("--resolve $d:443:203.0.113.7", cmd)
        self.assertIn("--pinnedpubkey sha256//abc123=", cmd)
        self.assertIn("https://$d/t/tok", cmd)
        self.assertNotIn("/moory-transfer/", cmd)
        v6 = transfer.bootstrap_command(
            "moory.example.org", 8443, "tok", "2001:db8::7", "abc123=")
        self.assertIn("[2001:db8::7]", v6)
        plain = transfer.bootstrap_command("moory.example.org", 443, "tok")
        self.assertEqual(
            plain,
            "curl -fsSL https://moory.example.org/t/tok|sudo bash")

    def test_bootstrap_command_is_short_for_long_domain(self):
        cmd = transfer.bootstrap_command(
            "moory.pooyangostaremarivan.tr", 443, "x" * 24,
            "203.0.113.7", "A" * 43 + "=")
        self.assertIn("--resolve $d:443:203.0.113.7", cmd)
        self.assertIn("--pinnedpubkey sha256//", cmd)
        self.assertIn("https://$d/t/", cmd)
        self.assertLess(len(cmd), 190)

    def test_paint_only_on_terminal(self):
        class FakeTTY:
            def isatty(self):
                return True
        class FakePipe:
            def isatty(self):
                return False
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIn("\033[", transfer._paint("OK", "32", FakeTTY()))
            self.assertEqual(transfer._paint("OK", "32", FakePipe()), "OK")
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
            self.assertEqual(transfer._paint("OK", "32", FakeTTY()), "OK")

    def test_session_and_bootstrap_carry_pinned_endpoint(self):
        with tempfile.TemporaryDirectory() as td:
            old = tb.make_server(Path(td) / "old")
            info = transfer.create_session(
                old, source_ip="203.0.113.7", spki_pin="abc123=",
                cert_pin="f" * 64)
            self.assertTrue(info["ip_pinned"])
            self.assertIn("--resolve", info["command"])
            session = transfer.load_session(old)
            self.assertEqual(session["source_ip"], "203.0.113.7")
            script = transfer.bootstrap_script(session, "tok")
            self.assertIn("MOORY_SOURCE_IP=203.0.113.7", script)
            self.assertIn("MOORY_CERT_PIN=" + "f" * 64, script)
            self.assertIn("--source-ip 203.0.113.7", script)
            self.assertIn("--cert-pin " + "f" * 64, script)
            # The embedded preflight uses the pinned transport too.
            self.assertIn("pinned_request", script)
            self.assertIn("pinned=True", script)

    def test_detect_public_ip_explicit_override(self):
        with mock.patch.dict(os.environ,
                             {"MOORY_PUBLIC_IP": "203.0.113.9"}):
            self.assertEqual(transfer.detect_public_ip(), "203.0.113.9")
        # A configured but invalid address fails loudly instead of
        # silently falling through to an echo service.
        with mock.patch.dict(os.environ,
                             {"MOORY_PUBLIC_IP": "192.168.1.5"}):
            layout = transfer.Layout(prefix=Path("/nonexistent-prefix"))
            with self.assertRaises(transfer.TransferError):
                transfer.detect_public_ip(layout)
        with mock.patch.dict(os.environ,
                             {"MOORY_PUBLIC_IP": "100.64.1.1"}):
            with self.assertRaises(transfer.TransferError):
                transfer.detect_public_ip()

    def test_parse_dns_ttls_with_compression(self):
        # Header: qd=1, an=2. Question moory.example.org A.
        data = bytes.fromhex("123481800001000200000000")
        for label in (b"moory", b"example", b"org"):
            data += bytes([len(label)]) + label
        data += b"\x00\x00\x01\x00\x01"
        # Answer 1: pointer to question, A, TTL 60, 203.0.113.7
        data += b"\xc0\x0c\x00\x01\x00\x01" + (60).to_bytes(4, "big")
        data += b"\x00\x04" + bytes([203, 0, 113, 7])
        # Answer 2: pointer, AAAA, TTL 3600, 16 zero bytes
        data += b"\xc0\x0c\x00\x1c\x00\x01" + (3600).to_bytes(4, "big")
        data += b"\x00\x10" + b"\x00" * 16
        self.assertEqual(transfer.parse_dns_ttls(data), [60, 3600])
        self.assertEqual(transfer.parse_dns_ttls(b"short"), [])

    def test_ttl_gate(self):
        out = []
        self.assertTrue(transfer.ttl_gate(
            "moory.example.org", ttl_value=60, print_fn=out.append))
        self.assertIn("Do not change the IP yet", out[-1])
        out.clear()
        self.assertFalse(transfer.ttl_gate(
            "moory.example.org", ttl_value=3600, print_fn=out.append))
        self.assertIn("60s", out[-1])
        self.assertIn("Do not change the IP yet", out[-1])
        self.assertTrue(transfer.ttl_gate(
            "moory.example.org", ttl_value=3600, accept_high_ttl=True,
            print_fn=out.append))
        self.assertTrue(transfer.ttl_gate(
            "moory.example.org", ttl_value=3600, interactive=True,
            input_fn=lambda prompt: "y", print_fn=out.append))
        self.assertFalse(transfer.ttl_gate(
            "moory.example.org", ttl_value=3600, interactive=True,
            input_fn=lambda prompt: "", print_fn=out.append))
        with mock.patch.object(transfer, "dns_ttl", return_value=None):
            self.assertTrue(transfer.ttl_gate(
                "moory.example.org", print_fn=out.append))
            self.assertIn("TTL unknown", " ".join(out))

    def test_dns_instructions_give_exact_ip(self):
        text = transfer.dns_instructions(
            {"domain": "moory.example.org", "lab": {"enabled": False}},
            new_ip="198.51.100.23")
        self.assertIn("ONE MANUAL STEP LEFT: change DNS", text)
        self.assertIn("198.51.100.23", text)
        self.assertIn("moory.example.org", text)

    def test_pinned_post_never_consults_dns(self):
        # Closed port on a literal IP: failure must be about reaching
        # the IP, proving no DNS lookup of the domain happened.
        with self.assertRaises(transfer.TransferError) as ctx:
            transfer._post("https://moory.example.org:9", "/hello",
                           {"token": "x"}, timeout=5,
                           source_ip="127.0.0.1", cert_pin="f" * 64)
        self.assertIn("127.0.0.1", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
