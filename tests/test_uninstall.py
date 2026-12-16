#!/usr/bin/env python3
"""Simulated full install -> full uninstall, in a sandbox prefix.

Builds a fake server tree (Moory + lab + broker + Caddy with another
site + Xray + /srv/dv-dev), runs scripts/uninstall.sh against it with
fake systemctl/caddy/user tools, and proves: everything Moory-owned is
gone, shared/unrelated things survive, a symlink target is never
followed, cancelling deletes nothing, and a second run is a no-op.
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "uninstall.sh"

FAKE_BIN = {
    "systemctl": "#!/bin/sh\necho \"systemctl $*\" >> \"$FAKE_LOG\"\nexit 0\n",
    "caddy": "#!/bin/sh\necho \"caddy $*\" >> \"$FAKE_LOG\"\nexit 0\n",
    "pkill": "#!/bin/sh\nexit 1\n",
    # id/getent succeed only while the marker file for that name exists;
    # userdel/groupdel remove the marker, like the real tools.
    "id": "#!/bin/sh\n[ -f \"$FAKE_STATE/user-$1\" ]\n",
    "getent": "#!/bin/sh\n[ \"$1\" = group ] && [ -f \"$FAKE_STATE/group-$2\" ]\n",
    "userdel": "#!/bin/sh\nrm -f \"$FAKE_STATE/user-$1\"\n",
    "groupdel": "#!/bin/sh\nrm -f \"$FAKE_STATE/group-$1\"\n",
}


def build_server(base: Path) -> Path:
    p = base / "server"
    (p / ".moory-uninstall-sandbox").parent.mkdir(parents=True)
    (p / ".moory-uninstall-sandbox").write_text("test\n")
    files = {
        "etc/moory/install.env": "MOORY_ROOT=/srv/moory\nMOORY_DOMAIN=moory.example.com\nMOORY_HTTPS_PORT=443\n",
        "etc/moory/caddy.env": "MOORY_TOKEN=secret\n",
        "etc/moory-lab/api.token": "secret\n",
        "srv/moory/config/projects.json": '{"dv_bot": {"path": "/srv/moory/repos/dv_bot"}}\n',
        "srv/moory/repos/dv_bot/README.md": "clone\n",
        "srv/moory/state/identity.json": "{}\n",
        "srv/moory/logs/audit.jsonl": "{}\n",
        "srv/moory/test-venvs/dv_bot/pyvenv.cfg": "home=/usr\n",
        "opt/moory/scripts/uninstall.sh": "# source checkout\n",
        "opt/moory-lab/app/lab.py": "# lab\n",
        "var/lib/moory-lab/queue.sqlite": "db",
        "var/lib/moory-test-broker/jobs/1.json": "{}",
        "var/lib/moory-test-jobs/1/snapshot.txt": "x",
        "var/log/moory/install.log": "log\n",
        "run/moory-test-broker/broker.sock": "",
        "usr/local/lib/moory/transfer.py": "# t\n",
        "usr/local/bin/moory": "#!/bin/sh\n",
        "usr/local/bin/moory-setup": "#!/bin/sh\n",
        "usr/local/bin/moory-configure-caddy": "#!/bin/sh\n",
        "etc/caddy/conf.d/moory.caddy": "moory.example.com { reverse_proxy 127.0.0.1:8787 }\n",
        "etc/caddy/conf.d/other.caddy": "other.example.com { respond \"ok\" }\n",
        "etc/systemd/system/caddy.service.d/moory.conf": "[Service]\n",
        "root/moory-backup-20261214-000000.tar.gz": "backup",
        "root/moory-lab-caddy-backup.AbC123": "backup",
        "etc/caddy/Caddyfile.backup-20261214-000000": "old\n",
        "var/lib/caddy/.local/share/caddy/certificates/acme/moory.example.com/cert.pem": "pem",
        "var/lib/caddy/.local/share/caddy/certificates/acme/lab.example.com/cert.pem": "pem",
        "var/lib/caddy/.local/share/caddy/certificates/acme/other.example.com/cert.pem": "pem",
        # Unrelated tenants that must survive:
        "srv/dv-dev/keep.txt": "keep\n",
        "usr/local/bin/xray": "binary",
        "etc/systemd/system/xray.service": "[Service]\n",
    }
    for unit in ("moory.service", "moory-fetch.service", "moory-fetch.timer",
                 "moory-test-broker.service", "moory-tests.slice",
                 "moory-update-recovery.service",
                 "moory-update-recovery-health.service",
                 "moory-lab-gateway.service", "moory-transfer-cert.service",
                 "moory-transfer-cert.timer"):
        files[f"etc/systemd/system/{unit}"] = "[Unit]\n"
    files["etc/systemd/system/moory-lab-mcp.service"] = (
        "[Service]\nExecStart=/opt/moory-lab/venv/bin/python -m lab "
        "--public-domain lab.example.com\n")
    files["etc/systemd/system/moory-tests.slice.d/10-resources.conf"] = "[Slice]\n"
    files["etc/caddy/Caddyfile"] = (
        "other.example.com {\n    respond \"ok\"\n}\n"
        "import /etc/caddy/conf.d/*.caddy\n\n"
        "# BEGIN MOORY LAB (managed separately; does not modify existing sites)\n"
        "lab.example.com {\n    reverse_proxy 127.0.0.1:8790\n}\n"
        "# END MOORY LAB\n")
    for rel, content in files.items():
        path = p / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    # A symlink inside the Moory tree pointing outside it: only the
    # link may be removed, never the target.
    (p / "srv/moory/escape").symlink_to(p / "srv/dv-dev")
    return p


class FullUninstallTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.server = build_server(base)
        self.fake_bin = base / "bin"
        self.fake_bin.mkdir()
        self.state = base / "state"
        self.state.mkdir()
        for name in ("moory", "moory-lab-api", "moory-lab-gw"):
            (self.state / f"user-{name}").write_text("")
        for name in ("moory", "moory-lab"):
            (self.state / f"group-{name}").write_text("")
        for name, body in FAKE_BIN.items():
            tool = self.fake_bin / name
            tool.write_text(body)
            tool.chmod(0o755)
        self.log = base / "fake.log"
        self.env = {
            **os.environ,
            "PATH": f"{self.fake_bin}:{os.environ['PATH']}",
            "MOORY_UNINSTALL_PREFIX": str(self.server),
            "FAKE_LOG": str(self.log),
            "FAKE_STATE": str(self.state),
            "NO_COLOR": "1",
        }

    def tearDown(self):
        self.tmp.cleanup()

    def run_uninstall(self, *args, stdin=""):
        return subprocess.run(
            ["bash", str(SCRIPT), *args], input=stdin, text=True,
            capture_output=True, env=self.env, timeout=60)

    def test_full_uninstall_removes_only_moory(self):
        result = self.run_uninstall("--yes")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        p = self.server
        for rel in ("srv/moory", "opt/moory", "opt/moory-lab", "etc/moory",
                    "etc/moory-lab", "var/lib/moory-lab",
                    "var/lib/moory-test-broker", "var/lib/moory-test-jobs",
                    "var/log/moory", "run/moory-test-broker",
                    "usr/local/lib/moory", "usr/local/bin/moory",
                    "usr/local/bin/moory-setup",
                    "usr/local/bin/moory-configure-caddy",
                    "etc/caddy/conf.d/moory.caddy",
                    "etc/systemd/system/moory.service",
                    "etc/systemd/system/moory-fetch.timer",
                    "etc/systemd/system/moory-test-broker.service",
                    "etc/systemd/system/moory-tests.slice",
                    "etc/systemd/system/moory-update-recovery.service",
                    "etc/systemd/system/moory-update-recovery-health.service",
                    "etc/systemd/system/moory-tests.slice.d",
                    "etc/systemd/system/moory-lab-mcp.service",
                    "etc/systemd/system/moory-lab-gateway.service",
                    "etc/systemd/system/moory-transfer-cert.timer",
                    "etc/systemd/system/caddy.service.d/moory.conf",
                    "root/moory-backup-20261214-000000.tar.gz",
                    "root/moory-lab-caddy-backup.AbC123",
                    "var/lib/caddy/.local/share/caddy/certificates/acme/moory.example.com",
                    "var/lib/caddy/.local/share/caddy/certificates/acme/lab.example.com"):
            self.assertFalse((p / rel).exists(), f"still present: {rel}")
        # Shared / unrelated survivors.
        for rel in ("srv/dv-dev/keep.txt", "usr/local/bin/xray",
                    "etc/systemd/system/xray.service",
                    "etc/caddy/conf.d/other.caddy",
                    "etc/caddy/Caddyfile.backup-20261214-000000",
                    "var/lib/caddy/.local/share/caddy/certificates/acme/other.example.com/cert.pem"):
            self.assertTrue((p / rel).exists(), f"wrongly removed: {rel}")
        caddyfile = (p / "etc/caddy/Caddyfile").read_text()
        self.assertIn("other.example.com", caddyfile)
        self.assertNotIn("MOORY LAB", caddyfile)
        self.assertNotIn("lab.example.com", caddyfile)
        # Import line stays: another conf.d site still uses it.
        self.assertIn("import /etc/caddy/conf.d/*.caddy", caddyfile)
        # Users/groups removed; units disabled + daemon-reloaded.
        self.assertEqual(list(self.state.iterdir()), [])
        log = self.log.read_text()
        for unit in ("moory.service", "moory-lab-mcp.service",
                     "moory-test-broker.service", "moory-transfer-cert.timer"):
            self.assertIn(f"disable --now {unit}", log)
        self.assertIn("daemon-reload", log)
        self.assertIn("reload caddy", log)
        self.assertIn("fully removed", result.stdout)
        self.assertIn("Kept on purpose", result.stdout)

    def test_second_run_is_noop(self):
        self.assertEqual(self.run_uninstall("--yes").returncode, 0)
        again = self.run_uninstall("--yes")
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertIn("Nothing to remove", again.stdout)

    def test_cancel_deletes_nothing(self):
        result = self.run_uninstall(stdin="no\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("cancelled", result.stdout)
        self.assertTrue((self.server / "srv/moory").exists())
        self.assertTrue((self.server / "etc/moory/install.env").exists())

    def test_yes_refused_outside_sandbox(self):
        env = {k: v for k, v in self.env.items()
               if k != "MOORY_UNINSTALL_PREFIX"}
        result = subprocess.run(["bash", str(SCRIPT), "--yes"], text=True,
                                capture_output=True, env=env, timeout=60)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("only allowed in the uninstall sandbox", result.stderr)


if __name__ == "__main__":
    unittest.main()
