"""Transfer bundle/manifest tests (PR2): age-encrypted, checksummed,
dirty-aware, epoch-guarded.  A fake `age` shim stands in when the real
binary is absent so manifest/checksum logic is always exercised; the
real binary is used automatically when installed."""
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("transfer", ROOT / "scripts/transfer.py")
transfer = importlib.util.module_from_spec(spec)
sys.modules["transfer"] = transfer
spec.loader.exec_module(transfer)

FAKE_AGE = r"""#!/usr/bin/env python3
import sys
args = sys.argv[1:]
data = sys.stdin.buffer.read()
if args[0] == '-r':
    sys.stdout.buffer.write(b'FAKEAGE:' + args[1].encode() + b'\n' + data[::-1])
elif args[0] == '-d':
    head, _, body = data.partition(b'\n')
    if not head.startswith(b'FAKEAGE:age1'):
        sys.exit(1)
    sys.stdout.buffer.write(body[::-1])
else:
    sys.exit(2)
"""
FAKE_KEYGEN = r"""#!/usr/bin/env python3
import sys
recipient = 'age1' + 'q' * 58
if sys.argv[1] == '-y':
    print(recipient)
else:
    out = sys.argv[sys.argv.index('-o') + 1]
    open(out, 'w').write('AGE-SECRET-KEY-FAKE\n')
    print('Public key: ' + recipient, file=sys.stderr)
"""


def make_server(base: Path, *, dirty=False, lab=True) -> transfer.Layout:
    layout = transfer.Layout(prefix=base)
    def write(dest, text, mode=0o600):
        path = layout.p(dest)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        os.chmod(path, mode)
    write("etc/moory/install.env",
          "MOORY_ROOT=/srv/moory\nMOORY_PORT=8787\nMOORY_DOMAIN=moory.example.org\n"
          "MOORY_HTTPS_PORT=443\nMOORY_LEGACY_TOKEN_DISABLED=0\n"
          "MOORY_SOURCE_COMMIT=" + "a" * 40 + "\n", 0o640)
    write("etc/moory/caddy.env", "MOORY_TOKEN=legacy-placeholder\n")
    write("etc/moory/install-manifest.json",
          json.dumps({"schema": 1, "source_commit": "a" * 40}))
    write("etc/moory/test-resources.json",
          json.dumps({"cpu_percent": 50, "memory_mb": 512}), 0o640)
    write("etc/moory/test-execution.json",
          json.dumps({"enabled": True, "root": "/srv/moory"}), 0o640)
    repo = layout.p("srv/moory/repos/demo")
    repo.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.org"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    (repo / "README.md").write_text("demo\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], check=True)
    # A local bare remote makes the clone "clean and pushed".
    bare = base / "remote.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(repo), str(bare)], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", str(bare)], check=True)
    subprocess.run(["git", "-C", str(repo), "fetch", "-q", "origin"], check=True)
    subprocess.run(["git", "-C", str(repo), "branch", "--set-upstream-to=origin/main"], check=True)
    if dirty:
        (repo / "README.md").write_text("demo\nuncommitted\n")
        (repo / "new.txt").write_text("untracked\n")
    write("srv/moory/config/projects.json", json.dumps(
        {"demo": {"repo": "owner/demo", "branch": "main",
                  "path": "/srv/moory/repos/demo"}}), 0o640)
    write("srv/moory/config/github-auth.env", "GITHUB_TOKEN_PATH=/srv/moory/config/github-token\n", 0o640)
    write("srv/moory/config/github-token", "gh-placeholder", 0o640)
    write("srv/moory/state/identities.json", json.dumps({"agents": {"muse": {"hash": "x"}}}))
    write("srv/moory/state/oauth.json", json.dumps({
        "clients": {"c1": {}}, "codes": {"k": {}}, "access": {"k": {}},
        "refresh": {"r": {}}, "credentials": [{"id": "passkey1"}],
        "enrollment": {"e": 1}, "challenges": {"c": 1},
        "session_secret": "s3cret-placeholder"}))
    write("srv/moory/logs/audit.jsonl", '{"event":"x"}\n')
    write("srv/moory/logs/askpass.tmp", "must-not-travel\n")
    write("srv/moory/.ssh/id_demo", "deploy-key-placeholder\n")
    write("srv/moory/.ssh/known_hosts", "github.com ssh-ed25519 AAAA\n")
    link = layout.p("etc/systemd/system/timers.target.wants/moory-fetch.timer")
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to("/etc/systemd/system/moory-fetch.timer")
    if lab:
        write("etc/moory-lab/api.token", "lab-token-placeholder\n")
        write("etc/moory-lab/worker.key", "worker-key-placeholder\n")
        write("etc/systemd/system/moory-lab-mcp.service",
              "ExecStart=/usr/bin/python -m lab --public-domain lab.example.org\n", 0o644)
        import sqlite3
        db = layout.p("var/lib/moory-lab/queue.sqlite")
        db.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db)); conn.execute("create table q (id int)")
        conn.execute("insert into q values (7)"); conn.commit(); conn.close()
    return layout


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        # Fake age only when the real one is missing.
        if not shutil.which("age"):
            bindir = base / "bin"; bindir.mkdir()
            for name, body in (("age", FAKE_AGE), ("age-keygen", FAKE_KEYGEN)):
                path = bindir / name
                path.write_text(body); os.chmod(path, 0o755)
            self._old_path = os.environ["PATH"]
            os.environ["PATH"] = f"{bindir}:{self._old_path}"
            self.addCleanup(os.environ.__setitem__, "PATH", self._old_path)
        self.src = make_server(base / "old")
        self.dst = transfer.Layout(prefix=base / "new")
        self.identity = base / "new" / "age.key"
        self.recipient = transfer.age_keygen(self.identity)
        self.bundle = base / "bundle.age"

    def test_roundtrip_restores_everything_that_matters(self):
        result = transfer.export_bundle(self.src, self.recipient, self.bundle, epoch=3)
        self.assertEqual(result["epoch"], 3)
        manifest, payload = transfer.verify_bundle(self.identity, self.bundle)
        self.assertEqual(manifest["domain"], "moory.example.org")
        self.assertTrue(manifest["fetch_timer_enabled"])
        self.assertEqual(manifest["lab"]["domain"], "lab.example.org")
        self.assertIn("srv/moory/config/github-token", payload)
        self.assertIn("srv/moory/.ssh/id_demo", payload)
        self.assertIn("etc/moory-lab/api.token", payload)
        # The operator test-resource allocation travels; the enabled
        # execution policy deliberately does not.
        self.assertEqual(json.loads(payload["etc/moory/test-resources.json"]),
                         {"cpu_percent": 50, "memory_mb": 512})
        self.assertNotIn("etc/moory/test-execution.json", payload)
        self.assertIn("var/lib/moory-lab/queue.sqlite", payload)
        self.assertNotIn("srv/moory/logs/askpass.tmp", payload)
        self.assertNotIn("srv/moory/.ssh/known_hosts", payload)
        oauth = json.loads(payload["srv/moory/state/oauth.json"])
        self.assertEqual(oauth["codes"], {})
        self.assertEqual(oauth["access"], {})
        self.assertEqual(oauth["enrollment"], {})
        self.assertEqual(oauth["refresh"], {"r": {}})
        self.assertEqual(oauth["credentials"], [{"id": "passkey1"}])
        transfer.apply_bundle(self.dst, manifest, payload)
        self.assertEqual(
            (self.dst.p("srv/moory/config/github-token")).read_text(), "gh-placeholder")
        mode = stat.S_IMODE(os.stat(self.dst.p("etc/moory/caddy.env")).st_mode)
        self.assertEqual(mode, 0o600)
        self.assertEqual(
            json.loads(self.dst.p("etc/moory/test-resources.json").read_text()),
            {"cpu_percent": 50, "memory_mb": 512})
        state = self.dst.transfer_state()
        self.assertEqual((state["epoch"], state["state"]), (3, "staging"))

    def test_tampered_bundle_is_rejected(self):
        transfer.export_bundle(self.src, self.recipient, self.bundle, epoch=1)
        raw = bytearray(self.bundle.read_bytes())
        raw[len(raw)//2] ^= 0xFF
        self.bundle.write_bytes(bytes(raw))
        with self.assertRaises(transfer.TransferError):
            transfer.verify_bundle(self.identity, self.bundle)

    def test_dirty_repo_stops_by_default_and_travels_when_allowed(self):
        dirty = make_server(Path(self.tmp.name) / "dirty", dirty=True)
        with self.assertRaises(transfer.TransferError) as ctx:
            transfer.export_bundle(dirty, self.recipient, self.bundle, epoch=1)
        self.assertIn("demo", str(ctx.exception))
        transfer.export_bundle(dirty, self.recipient, self.bundle, epoch=1,
                               allow_dirty=True)
        manifest, payload = transfer.verify_bundle(self.identity, self.bundle)
        self.assertEqual(manifest["transferred_repos"][0]["name"], "demo")
        self.assertIn("srv/moory/repos/demo/new.txt", payload)
        self.assertIn(b"uncommitted", payload["srv/moory/repos/demo/README.md"])

    def test_older_epoch_is_refused(self):
        transfer.export_bundle(self.src, self.recipient, self.bundle, epoch=5)
        manifest, payload = transfer.verify_bundle(self.identity, self.bundle)
        transfer.apply_bundle(self.dst, manifest, payload)
        transfer.export_bundle(self.src, self.recipient, self.bundle, epoch=4)
        manifest, payload = transfer.verify_bundle(self.identity, self.bundle)
        with self.assertRaises(transfer.TransferError):
            transfer.apply_bundle(self.dst, manifest, payload)

    def test_preflight_reports_attention_and_pin(self):
        report = transfer.preflight(self.src)
        self.assertEqual(report["attention"], [])
        self.assertEqual(report["source_commit"], "a" * 40)
        self.assertEqual(report["projects"][0]["name"], "demo")
        self.assertTrue(report["projects"][0]["head"])


if __name__ == "__main__":
    unittest.main()
