"""Activation-failure regressions (real transfer to a host also running
Xray/psiphon): port 80 was free at preflight but taken by activation
time, Caddy failed to bind AFTER the old server froze, and the error
showed the head of Caddy's JSON logs instead of the bind error."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_transfer_bundle as tb

transfer = tb.transfer
MANIFEST = {"epoch": 3, "domain": "moory.example.org", "https_port": 443,
            "port": 8787, "source_commit": "abc123"}


class ActivationReadyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.layout = transfer.Layout(prefix=Path(self.tmp.name))

    def test_busy_port80_blocks_before_freeze_and_names_program(self):
        with self.assertRaises(transfer.TransferError) as ctx:
            transfer.check_activation_ready(
                self.layout, MANIFEST,
                listeners=lambda p: ["xray-linux-amd6"] if p == 80 else [],
                validator=lambda: (True, ""))
        msg = str(ctx.exception)
        self.assertIn("port 80", msg)
        self.assertIn("xray-linux-amd6", msg)
        self.assertIn("NOT frozen", msg)

    def test_caddy_itself_on_ports_is_fine(self):
        transfer.check_activation_ready(
            self.layout, MANIFEST,
            listeners=lambda p: ["caddy"],
            validator=lambda: (True, ""))

    def test_invalid_existing_caddy_config_blocks_before_freeze(self):
        with self.assertRaises(transfer.TransferError) as ctx:
            transfer.check_activation_ready(
                self.layout, MANIFEST,
                listeners=lambda p: [],
                validator=lambda: (False, "bad directive"))
        self.assertIn("NOT frozen", str(ctx.exception))
        self.assertIn("bad directive", str(ctx.exception))

    def test_port_listeners_parses_ss_output(self):
        fake = subprocess.CompletedProcess(
            [], 0,
            stdout=b'LISTEN 0 4096 *:80 *:* users:(("xray",pid=1,fd=3))\n',
            stderr=b"")
        self.assertEqual(
            transfer.port_listeners(80, runner=lambda cmd: fake), ["xray"])


class ErrorTailTests(unittest.TestCase):
    def test_run_error_shows_tail_not_head(self):
        script = ("import sys; print('info log line ' * 100, file=sys.stderr);"
                  "print('bind: address already in use', file=sys.stderr);"
                  "sys.exit(1)")
        with self.assertRaises(transfer.TransferError) as ctx:
            transfer.run([sys.executable, "-c", script])
        self.assertIn("bind: address already in use", str(ctx.exception))


class ResumeActivationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.layout = transfer.Layout(prefix=Path(self.tmp.name))

    def test_resume_without_manifest_is_clear_error(self):
        with self.assertRaises(transfer.TransferError) as ctx:
            transfer.resume_activation(self.layout)
        self.assertIn("nothing to resume", str(ctx.exception))

    def test_resume_activates_from_saved_manifest(self):
        path = transfer._manifest_file(self.layout)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(MANIFEST))
        out = transfer.resume_activation(self.layout)
        self.assertEqual(out["state"], "active")
        self.assertEqual(self.layout.transfer_state()["state"], "active")
        self.assertEqual(self.layout.transfer_state()["epoch"], 3)


class MenuRollbackTests(unittest.TestCase):
    def test_menu_rollback_confirms_and_forces(self):
        menu = (Path(__file__).resolve().parent.parent
                / "scripts" / "moory").read_text()
        self.assertIn("transfer.py rollback --force", menu)
        self.assertNotIn("transfer.py rollback;;", menu)




class PortCheckFailClosedTests(unittest.TestCase):
    """Batch-2 regression: the pre-freeze port check must never treat
    an unverifiable or unnamed listener as free, must cover UDP on the
    HTTPS port and 443 for the lab, and activation must retry by
    itself instead of demanding a manual resume."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.layout = transfer.Layout(prefix=Path(self.tmp.name))

    def test_unverifiable_port_blocks_before_freeze(self):
        with self.assertRaises(transfer.TransferError) as ctx:
            transfer.check_activation_ready(
                self.layout, MANIFEST,
                listeners=lambda p, proto="tcp": None,
                validator=lambda: (True, ""))
        self.assertIn("could not verify", str(ctx.exception))
        self.assertIn("NOT frozen", str(ctx.exception))

    def test_udp_https_blocker_named_before_freeze(self):
        def listeners(port, protocol="tcp"):
            return ["xray"] if (port, protocol) == (443, "udp") else []
        with self.assertRaises(transfer.TransferError) as ctx:
            transfer.check_activation_ready(
                self.layout, MANIFEST, listeners=listeners,
                validator=lambda: (True, ""))
        self.assertIn("UDP port 443", str(ctx.exception))
        self.assertIn("xray", str(ctx.exception))

    def test_lab_requires_443_even_on_custom_https_port(self):
        manifest = dict(MANIFEST, https_port=8443,
                        lab={"enabled": True,
                             "domain": "lab.example.org"})
        def listeners(port, protocol="tcp"):
            return ["psiphon"] if port == 443 else []
        with self.assertRaises(transfer.TransferError) as ctx:
            transfer.check_activation_ready(
                self.layout, manifest, listeners=listeners,
                validator=lambda: (True, ""))
        self.assertIn("port 443", str(ctx.exception))
        self.assertIn("psiphon", str(ctx.exception))

    def test_port_listeners_unknown_and_failure(self):
        unnamed = subprocess.CompletedProcess(
            [], 0, stdout=b"LISTEN 0 4096 *:80 *:*\n", stderr=b"")
        self.assertEqual(
            transfer.port_listeners(80, runner=lambda cmd: unnamed),
            ["<unknown program>"])
        failed = subprocess.CompletedProcess([], 1, stdout=b"",
                                             stderr=b"nope")
        self.assertIsNone(
            transfer.port_listeners(80, runner=lambda cmd: failed))
        def boom(cmd):
            raise OSError("ss missing")
        self.assertIsNone(transfer.port_listeners(80, runner=boom))

    def test_configure_caddy_checks_port80_and_names_holder(self):
        script = (Path(__file__).resolve().parent.parent
                  / "scripts" / "configure-caddy.sh").read_text()
        self.assertIn("check_port_free tcp 80", script)
        self.assertIn("is occupied by", script)


class ActivationRetryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.layout = transfer.Layout(prefix=Path(self.tmp.name))

    def test_transient_failure_recovers_without_manual_resume(self):
        calls, slept, printed = [], [], []
        def activator(layout, manifest):
            calls.append(1)
            if len(calls) < 3:
                raise transfer.TransferError("bind: address in use")
        transfer.activate_with_retry(
            self.layout, MANIFEST, activator=activator,
            checker=lambda layout, manifest: None,
            delays=(1, 2, 3), sleep=slept.append,
            print_fn=printed.append)
        self.assertEqual(len(calls), 3)
        self.assertEqual(slept, [1, 2])
        self.assertTrue(any("Retrying automatically" in m
                            for m in printed))

    def test_port_freed_during_window_then_activates(self):
        state = {"blocked": True, "activated": False}
        def checker(layout, manifest):
            if state["blocked"]:
                raise transfer.TransferError(
                    "TCP port 80 on this server is now used by xray")
        def sleep(_delay):
            state["blocked"] = False  # owner frees it during window
        transfer.activate_with_retry(
            self.layout, MANIFEST,
            activator=lambda l, m: state.__setitem__("activated", True),
            checker=checker, delays=(5, 5), sleep=sleep,
            print_fn=lambda m: None)
        self.assertTrue(state["activated"])

    def test_retry_window_exhausted_raises_last_error(self):
        calls = []
        def activator(layout, manifest):
            calls.append(1)
            raise transfer.TransferError("still busy")
        with self.assertRaises(transfer.TransferError) as ctx:
            transfer.activate_with_retry(
                self.layout, MANIFEST, activator=activator,
                checker=lambda layout, manifest: None,
                delays=(1, 1), sleep=lambda d: None,
                print_fn=lambda m: None)
        self.assertIn("still busy", str(ctx.exception))
        self.assertEqual(len(calls), 3)


if __name__ == "__main__":
    unittest.main()
