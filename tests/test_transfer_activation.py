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


if __name__ == "__main__":
    unittest.main()
