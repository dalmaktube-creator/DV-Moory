"""Transfer PR5 tests: lab preservation + new-domain scenario."""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_transfer_bundle as tb

transfer = tb.transfer
ROOT = Path(__file__).resolve().parents[1]


class LabDomainTests(unittest.TestCase):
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
        self.src = tb.make_server(base / "old")
        self.dst = transfer.Layout(prefix=base / "new")
        self.identity = base / "age.key"
        self.recipient = transfer.age_keygen(self.identity)
        self.bundle = base / "bundle.age"

    def test_new_domain_rewrites_endpoint_and_warns(self):
        transfer.export_bundle(self.src, self.recipient, self.bundle, epoch=2)
        manifest, payload = transfer.verify_bundle(self.identity, self.bundle)
        manifest["new_domain"] = "new.example.org"
        transfer.apply_bundle(self.dst, manifest, payload, state="active")
        env = self.dst.p("etc/moory/install.env").read_text()
        self.assertIn("MOORY_DOMAIN=new.example.org", env)
        self.assertIn("MOORY_PUBLIC_URL=https://new.example.org", env)
        state = self.dst.transfer_state()
        self.assertEqual(state["original_domain"], "moory.example.org")
        self.assertEqual(state["new_domain"], "new.example.org")
        instructions = transfer.dns_instructions(manifest)
        self.assertIn("NEW DOMAIN", instructions)
        self.assertIn("lab.example.org", instructions)
        out = transfer.finish_new(self.dst)
        self.assertTrue(any("passkey" in w for w in out["warnings"]))

    def test_same_domain_has_no_reconnect_warnings(self):
        transfer.export_bundle(self.src, self.recipient, self.bundle, epoch=2)
        manifest, payload = transfer.verify_bundle(self.identity, self.bundle)
        transfer.apply_bundle(self.dst, manifest, payload, state="active")
        out = transfer.finish_new(self.dst)
        self.assertEqual(out["warnings"], [])
        self.assertNotIn("NEW DOMAIN", transfer.dns_instructions(manifest))

    def test_lab_tokens_and_queue_travel_and_preserve_mode_exists(self):
        transfer.export_bundle(self.src, self.recipient, self.bundle, epoch=2)
        manifest, payload = transfer.verify_bundle(self.identity, self.bundle)
        self.assertEqual(payload["etc/moory-lab/api.token"],
                         b"lab-token-placeholder\n")
        self.assertIn("var/lib/moory-lab/queue.sqlite", payload)
        script = (ROOT / "scripts/install-lab.sh").read_text()
        self.assertIn("MOORY_LAB_PRESERVE", script)
        self.assertIn("Preserve mode requires restored lab tokens", script)
        # Token generation is skipped in preserve mode.
        self.assertIn('if [[ $PRESERVE != 1 ]]; then\npython3', script)


if __name__ == "__main__":
    unittest.main()
