"""Regression: upgrade from a pre-auth install driven by the OLD updater.

The old updater (3e9dcb2) pulls the source checkout but copies only
server.py into the app directory, never reconfigures Caddy, and never
rewrites install.env. The new runtime must still start and serve:
identity.py/oauth.py load from the source checkout, the legacy token
arrives via the unit's EnvironmentFile (MOORY_TOKEN), public_base is
derived from the recorded domain, and the pre-auth Caddy Bearer-only
rule is migrated away before start.
"""
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src/moory"


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class LegacyUpgradeLayoutTests(unittest.TestCase):
    def test_old_updater_layout_starts_and_serves(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            app = base / "app"          # only server.py lands here
            source = base / "source"    # pulled checkout with auth modules
            root = base / "root"
            for directory in (app, source, root / "config", root / "logs",
                              root / "state", root / "repos"):
                directory.mkdir(parents=True)
            shutil.copy(SRC / "server.py", app / "server.py")
            shutil.copy(SRC / "identity.py", source / "identity.py")
            shutil.copy(SRC / "oauth.py", source / "oauth.py")
            self.assertFalse((app / "identity.py").exists())
            self.assertFalse((app / "oauth.py").exists())
            (root / "config/projects.json").write_text("{}")
            (root / "logs/audit.jsonl").touch()

            port = free_port()
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith("MOORY_")}
            env.update({
                "MOORY_ROOT": str(root),
                "MOORY_PORT": str(port),
                "MOORY_SOURCE_DIR": str(source),
                # Legacy token exactly as the unit delivers it:
                # EnvironmentFile=/etc/moory/caddy.env -> MOORY_TOKEN.
                "MOORY_TOKEN": "legacy-upgrade-test-token",
                "MOORY_LEGACY_TOKEN_FILE": str(base / "missing-caddy.env"),
                # Pre-auth install.env: domain recorded, no public URL.
                "MOORY_DOMAIN": "mcp.example.test",
                "MOORY_HTTPS_PORT": "443",
            })
            process = subprocess.Popen(
                [sys.executable, str(app / "server.py")], env=env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            try:
                deadline = time.time() + 60
                ready = False
                while time.time() < deadline:
                    if process.poll() is not None:
                        self.fail("server exited during startup:\n"
                                  + (process.stdout.read() if process.stdout else ""))
                    try:
                        urllib.request.urlopen(
                            f"http://127.0.0.1:{port}/mcp", timeout=1).close()
                        ready = True
                    except urllib.error.HTTPError:
                        ready = True
                    except OSError:
                        time.sleep(0.2)
                    if ready:
                        break
                self.assertTrue(ready, "server did not start in old-updater layout")

                def request(path, token=None, payload=None):
                    headers = {"Accept": "application/json, text/event-stream"}
                    data = None
                    if token:
                        headers["Authorization"] = f"Bearer {token}"
                    if payload is not None:
                        headers["Content-Type"] = "application/json"
                        data = json.dumps(payload).encode()
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}", data=data,
                        headers=headers)
                    try:
                        with urllib.request.urlopen(req, timeout=10) as resp:
                            return resp.status, resp.headers, resp.read().decode()
                    except urllib.error.HTTPError as exc:
                        return exc.code, exc.headers, exc.read().decode()

                status, headers, _ = request("/mcp")
                self.assertEqual(status, 401)
                self.assertIn(
                    "https://mcp.example.test/.well-known/oauth-protected-resource/mcp",
                    headers.get("WWW-Authenticate", ""))

                status, _, body = request(
                    "/.well-known/oauth-protected-resource/mcp")
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body)["resource"],
                                 "https://mcp.example.test/mcp")

                status, _, body = request(
                    "/mcp", token="legacy-upgrade-test-token",
                    payload={"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                             "params": {}})
                self.assertEqual(status, 200, body[:500])
                tools = json.loads(body)["result"]["tools"]
                names = {tool["name"] for tool in tools}
                self.assertIn("list_projects", names)
                self.assertIn("find_symbol", names)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


LEGACY_CADDY = """https://mcp.example.test:443 {
    @unauthorized not header Authorization "Bearer {$MOORY_TOKEN}"
    respond @unauthorized 401
    reverse_proxy 127.0.0.1:8787 {
        header_up Host 127.0.0.1:8787
        transport http {
            dial_timeout 5s
        }
    }
}
"""


class CaddyMigrationTests(unittest.TestCase):
    def run_migrate(self, base, conf_text, caddy_ok=True):
        conf = base / "moory.caddy"
        conf.write_text(conf_text)
        bindir = base / "bin"
        bindir.mkdir(exist_ok=True)
        (bindir / "caddy").write_text(
            "#!/bin/sh\nexit %d\n" % (0 if caddy_ok else 1))
        (bindir / "systemctl").write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = is-active ]; then exit 0; fi\n"
            "echo \"$@\" >> \"%s/systemctl.log\"\n" % base)
        for stub in ("caddy", "systemctl"):
            (bindir / stub).chmod(0o755)
        env = {**os.environ,
               "PATH": f"{bindir}:{os.environ['PATH']}",
               "MOORY_CADDY_CONF": str(conf),
               "MOORY_CADDYFILE": str(base / "Caddyfile"),
               "MOORY_CADDY_ENV": str(base / "caddy.env")}
        (base / "Caddyfile").write_text("import conf.d/*.caddy\n")
        (base / "caddy.env").write_text("MOORY_TOKEN=test-token\n")
        result = subprocess.run(
            ["bash", str(ROOT / "scripts/migrate-caddy-auth.sh")],
            env=env, capture_output=True, text=True, timeout=30)
        return conf, result

    def test_legacy_rule_migrated_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            conf, result = self.run_migrate(base, LEGACY_CADDY)
            self.assertEqual(result.returncode, 0, result.stderr)
            text = conf.read_text()
            self.assertNotIn("@unauthorized", text)
            self.assertIn("header_up X-Forwarded-For {remote_host}", text)
            self.assertIn("reverse_proxy 127.0.0.1:8787", text)
            self.assertTrue(Path(str(conf) + ".pre-auth-migration").exists())
            self.assertIn("reload caddy",
                          (base / "systemctl.log").read_text())
            # Idempotent: second run changes nothing.
            _, again = self.run_migrate(base, text)
            self.assertEqual(again.returncode, 0, again.stderr)
            self.assertEqual(conf.read_text(), text)

    def test_validation_failure_restores_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            conf, result = self.run_migrate(base, LEGACY_CADDY, caddy_ok=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(conf.read_text(), LEGACY_CADDY)

    def test_unrecognized_rule_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            custom = LEGACY_CADDY.replace(
                '@unauthorized not header Authorization "Bearer {$MOORY_TOKEN}"',
                '@unauthorized not remote_ip 10.0.0.0/8')
            conf, result = self.run_migrate(base, custom)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(conf.read_text(), custom)


class LegacyUpgradeStaticTests(unittest.TestCase):
    def test_unit_and_cli_wiring(self):
        unit = (ROOT / "systemd/moory.service").read_text()
        self.assertIn("EnvironmentFile=-/etc/moory/caddy.env", unit)
        self.assertIn("migrate-caddy-auth.sh", unit)
        self.assertIn("/opt/moory/scripts/migrate-caddy-auth.sh", unit)
        cli = (ROOT / "scripts/moory").read_text()
        self.assertIn("update) need_root; /usr/local/lib/moory/update.sh;;", cli)
        self.assertIn("auth_cli identity.py", cli)
        self.assertIn("auth_cli oauth.py", cli)
        self.assertIn("/opt/moory/src/moory/$module", cli)
        self.assertIn("oauth enroll-passkey", cli)  # usage line
        for script in ("scripts/update.sh", "scripts/install.sh"):
            self.assertIn("migrate-caddy-auth.sh",
                          (ROOT / script).read_text(), script)
        server = (SRC / "server.py").read_text()
        self.assertIn("/opt/moory/src/moory", server)
        self.assertIn("_trusted_source_dir", server)

    def test_execstartpre_migration_survives_systemd_expansion(self):
        # Live incident: the ExecStartPre loop used a shell variable
        # ($s), but systemd expands $VAR in Exec lines itself -- unknown
        # variables become empty -- so /bin/sh received a loop over
        # empty paths, migrated nothing, and exited 0. The upgrade was
        # declared successful while the pre-auth Caddy rule still
        # rejected every per-agent token and OAuth request.
        unit = (ROOT / "systemd/moory.service").read_text()
        line = next(entry for entry in unit.splitlines()
                    if entry.startswith("ExecStartPre=")
                    and "migrate-caddy-auth.sh" in entry)
        self.assertNotIn(
            "$", line,
            "systemd expands $VAR in Exec lines before the shell runs; "
            "the migration command must not contain shell variables")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            stub = base / "migrate-caddy-auth.sh"
            marker = base / "migrated"
            stub.write_text(f"#!/bin/sh\ntouch {marker}\n")
            stub.chmod(0o755)
            command = line.removeprefix("ExecStartPre=+")
            command = command.replace(
                "/usr/local/lib/moory/migrate-caddy-auth.sh",
                str(base / "missing-migrate-caddy-auth.sh"))
            command = command.replace(
                "/opt/moory/scripts/migrate-caddy-auth.sh", str(stub))
            argv = shlex.split(command)
            self.assertEqual(argv[:2], ["/bin/sh", "-c"])
            script = argv[2]
            # Simulate systemd variable expansion: $$ is a literal $,
            # $NAME / ${NAME} expand from the unit environment (empty
            # for names the unit does not define).
            script = script.replace("$$", "\0")
            script = re.sub(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", "", script)
            script = re.sub(r"\$[A-Za-z_][A-Za-z0-9_]*", "", script)
            script = script.replace("\0", "$")
            result = subprocess.run(
                ["/bin/sh", "-c", script],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(
                marker.exists(),
                "ExecStartPre did not execute the migration script "
                "after systemd-style variable expansion")

    def test_healthcheck_gates_on_oauth_metadata(self):
        # The old updater installs healthcheck.sh from the pulled
        # source, so this gate runs even for pre-auth upgrades: an
        # upgrade that leaves the Caddy Bearer-only rule in place must
        # fail health (and roll back) instead of reporting success.
        health = (ROOT / "scripts/healthcheck.sh").read_text()
        self.assertIn("/.well-known/oauth-protected-resource/mcp", health)
        self.assertIn("authorization_servers", health)

    def test_healthcheck_gates_on_connect_page(self):
        # Regression: /connect lives in oauth.py. An update that left a
        # stale oauth module beside a new server.py passed health while
        # /connect answered 404 live. Health must gate on the page
        # locally and publicly, and the updater must prove installed
        # modules match the downloaded source before restarting.
        health = (ROOT / "scripts/healthcheck.sh").read_text()
        self.assertIn("/connect", health)
        self.assertIn("Connect an AI to Moory", health)
        self.assertGreaterEqual(health.count("/connect"), 2)
        update = (ROOT / "scripts/update.sh").read_text()
        self.assertIn('cmp -s "$module" "$ROOT/app/$(basename "$module")"', update)
        self.assertIn('rm -rf "$ROOT/app/__pycache__"', update)


if __name__ == "__main__":
    unittest.main()
