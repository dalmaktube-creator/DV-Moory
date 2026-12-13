"""Activation: every Python project with tests, auto-detected."""
import contextlib
import grp
import io
import os
import re
import subprocess
import json
import sys
import tempfile
import unittest
import unittest.mock
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src/moory"))
import test_activation as activation  # noqa: E402
import test_profiles as tp  # noqa: E402


class ActivationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.registry = root / "config/projects.json"
        self.registry.parent.mkdir(parents=True)
        self.policy = root / "test-execution.json"
        self.resources = root / "test-resources.json"
        self.dropin = root / "moory-tests.slice.d/10-resources.conf"
        self.capacity = {"cpu_cores": 2, "cpu_percent": 200,
                         "memory_mb": 4096}
        self.marker = root / "escape-test.json"
        registry = {}
        for name in ("dv-moory", "dv-lab", "wg-gaming-panel"):
            repo = root / "repos" / name
            repo.mkdir(parents=True)
            registry[name] = {"repo": f"owner/{name}", "branch": "main",
                              "path": str(repo)}
        for name in ("dv-moory", "dv-lab"):
            tests = root / "repos" / name / "tests"
            tests.mkdir()
            (tests / "test_smoke.py").write_text(
                "import unittest\n")
        # Android-shaped project: detected and skipped, never enabled.
        (root / "repos/wg-gaming-panel/build.gradle.kts").write_text("")
        self.registry.write_text(json.dumps(registry))
        self.policy.write_text(json.dumps({"enabled": False,
                                           "root": "/srv/moory"}))

    def tearDown(self):
        self.tmp.cleanup()

    def write_marker(self, when=None, ok=True, checks=None):
        when = when or datetime.now(timezone.utc)
        self.marker.write_text(json.dumps({
            "ok": ok, "time": when.isoformat(),
            "checks": checks or {"network_blocked": True,
                                 "secrets_unreadable": True}}))

    def test_enable_requires_fresh_passing_escape_marker(self):
        with self.assertRaises(activation.ActivationError):
            activation.enable(self.registry, self.policy, self.marker)
        self.write_marker(ok=False)
        with self.assertRaises(activation.ActivationError):
            activation.enable(self.registry, self.policy, self.marker)
        self.write_marker(checks={"network_blocked": False})
        with self.assertRaises(activation.ActivationError):
            activation.enable(self.registry, self.policy, self.marker)
        self.write_marker(when=datetime.now(timezone.utc)
                          - timedelta(days=31))
        with self.assertRaises(activation.ActivationError):
            activation.enable(self.registry, self.policy, self.marker)
        # Nothing was enabled by the failed attempts.
        status = activation.status(self.registry, self.policy, self.marker)
        self.assertFalse(status["policy_enabled"])

    def test_enable_detected_python_projects_with_hard_caps(self):
        self.write_marker()
        with self.assertRaises(activation.ActivationError):
            activation.enable(self.registry, self.policy, self.marker,
                              projects=["wg-gaming-panel"])
        with self.assertRaises(activation.ActivationError):
            activation.enable(self.registry, self.policy, self.marker,
                              projects=["dv_bot"])
        result = activation.enable(self.registry, self.policy, self.marker,
                                   capacity=self.capacity)
        self.assertEqual(result["projects"], ["dv-lab", "dv-moory"])
        self.assertEqual(result["skipped"][0]["project"],
                         "wg-gaming-panel")
        self.assertIn("Android", result["skipped"][0]["reason"])
        self.assertEqual(result["caps"]["memory_mb"], 1024)
        self.assertEqual(result["caps"]["cpu_percent"], 100)
        self.assertEqual(result["caps"]["timeout_seconds"], 300)
        registry = json.loads(self.registry.read_text())
        for name in ("dv-moory", "dv-lab"):
            profile = registry[name]["test_profiles"]["python-unit"]
            self.assertTrue(profile["enabled"])
            validated = tp.validate_profile("python-unit", profile)
            self.assertEqual(validated["network"], "none")
        self.assertNotIn("test_profiles", registry["wg-gaming-panel"])
        self.assertTrue(json.loads(self.policy.read_text())["enabled"])
        status = activation.status(self.registry, self.policy, self.marker)
        self.assertTrue(status["policy_enabled"])
        self.assertTrue(status["projects"]["dv-moory"]["profile_enabled"])

    def test_disable_turns_everything_off(self):
        self.write_marker()
        activation.enable(self.registry, self.policy, self.marker)
        result = activation.disable(self.registry, self.policy)
        self.assertFalse(result["enabled"])
        registry = json.loads(self.registry.read_text())
        for name in ("dv-moory", "dv-lab"):
            self.assertFalse(
                registry[name]["test_profiles"]["python-unit"]["enabled"])
        self.assertFalse(json.loads(self.policy.read_text())["enabled"])

    def test_dvbot_needs_provisioned_venv_and_keeps_shape(self):
        registry = json.loads(self.registry.read_text())
        repo = Path(self.tmp.name) / "repos/dv_bot"
        (repo / "tests").mkdir(parents=True)
        for index in range(41):
            (repo / "tests" / f"test_{index}.py").write_text("")
        (repo / "requirements.txt").write_text("requests>=2\n")
        registry["dv_bot"] = {"repo": "owner/dv_bot", "branch": "main",
                              "path": str(repo)}
        self.registry.write_text(json.dumps(registry))
        self.write_marker()
        # No operator venv yet: clear refusal, nothing changed.
        with self.assertRaises(activation.ActivationError) as caught:
            activation.enable(self.registry, self.policy, self.marker,
                              projects=["dv_bot"],
                              capacity=self.capacity)
        self.assertIn("menu option 11", str(caught.exception))
        self.assertNotIn(
            "test_profiles",
            json.loads(self.registry.read_text())["dv_bot"])
        # Provision a minimal venv shape and enable.
        venv = Path(self.tmp.name) / "test-venvs/dv_bot"
        (venv / "bin").mkdir(parents=True)
        (venv / "bin/python").write_text("#!/bin/sh\n")
        (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
        result = activation.enable(
            self.registry, self.policy, self.marker,
            projects=["dv_bot"], capacity=self.capacity)
        self.assertEqual(result["projects"], ["dv_bot"])
        profile = json.loads(self.registry.read_text())[
            "dv_bot"]["test_profiles"]["python-unit"]
        self.assertEqual(profile["venv"], "dv_bot")
        self.assertTrue(profile["selectors_required"])
        self.assertEqual(profile["default_args"], [])
        # Disable flips enabled only; shape survives for re-enable.
        activation.disable(self.registry, self.policy)
        profile = json.loads(self.registry.read_text())[
            "dv_bot"]["test_profiles"]["python-unit"]
        self.assertFalse(profile["enabled"])
        self.assertEqual(profile["venv"], "dv_bot")
        self.assertTrue(profile["selectors_required"])

    def test_set_resources_persists_and_rewrites_profiles(self):
        self.write_marker()
        activation.enable(self.registry, self.policy, self.marker,
                          capacity=self.capacity)
        result = activation.set_resources(
            self.registry, self.policy, 50, 512,
            resources_path=self.resources, capacity=self.capacity,
            slice_dropin=self.dropin)
        self.assertEqual(result["updated_projects"],
                         ["dv-lab", "dv-moory"])
        self.assertEqual(json.loads(self.resources.read_text()),
                         {"cpu_percent": 50, "memory_mb": 512})
        registry = json.loads(self.registry.read_text())
        for name in ("dv-moory", "dv-lab"):
            profile = registry[name]["test_profiles"]["python-unit"]
            self.assertTrue(profile["enabled"])
            self.assertEqual(profile["cpu_percent"], 50)
            self.assertEqual(profile["memory_mb"], 512)
        dropin = self.dropin.read_text()
        self.assertIn("MemoryMax=512M", dropin)
        self.assertIn("CPUQuota=50%", dropin)
        info = activation.resources_info(self.resources, self.capacity)
        self.assertEqual(info["server"], {"cpu_cores": 2,
                                          "memory_mb": 4096})
        self.assertEqual(info["current"]["cpu_cores"], 0.5)
        self.assertEqual(info["default"]["memory_mb"], 1024)
        self.assertEqual(info["minimum"], {"cpu_percent": 25,
                                           "cpu_cores": 0.25,
                                           "memory_mb": 256})
        self.assertEqual(info["maximum"]["cpu_cores"], 2)
        text = activation.format_resources(info)
        for expected in ("Server capacity:", "Current allocation: 0.5",
                         "Default allocation: 1", "Minimum allocation: 0.25",
                         "Maximum allocation: 2"):
            self.assertIn(expected, text)

    def test_set_resources_rejects_below_minimum_and_above_capacity(self):
        for cpu, memory in ((24, 512), (50, 255), (201, 512), (50, 4097)):
            with self.assertRaises(activation.ActivationError,
                                   msg=f"{cpu}/{memory}"):
                activation.set_resources(
                    self.registry, self.policy, cpu, memory,
                    resources_path=self.resources, capacity=self.capacity,
                    slice_dropin=self.dropin)
            # Nothing was written by the rejected attempt.
            self.assertFalse(self.resources.exists())
            self.assertFalse(self.dropin.exists())

    def test_enable_uses_allocation_and_disable_preserves_it(self):
        activation.set_resources(
            self.registry, self.policy, 50, 512,
            resources_path=self.resources, capacity=self.capacity)
        self.write_marker()
        result = activation.enable(
            self.registry, self.policy, self.marker,
            resources_path=self.resources, capacity=self.capacity)
        self.assertEqual(result["caps"]["cpu_percent"], 50)
        self.assertEqual(result["caps"]["memory_mb"], 512)
        activation.disable(self.registry, self.policy,
                           resources_path=self.resources)
        registry = json.loads(self.registry.read_text())
        profile = registry["dv-moory"]["test_profiles"]["python-unit"]
        self.assertFalse(profile["enabled"])
        self.assertEqual(profile["cpu_percent"], 50)
        self.assertEqual(activation.read_resources(self.resources),
                         {"cpu_percent": 50, "memory_mb": 512})
        status = activation.status(self.registry, self.policy, self.marker,
                                   resources_path=self.resources,
                                   capacity=self.capacity)
        self.assertEqual(status["caps"]["memory_mb"], 512)
        self.assertEqual(status["resources"]["current"]["cpu_cores"], 0.5)

    def test_transferred_allocation_above_capacity(self):
        # Stored on a bigger server, read on a smaller one.
        self.resources.write_text(json.dumps(
            {"cpu_percent": 200, "memory_mb": 4096}))
        small = {"cpu_cores": 1, "cpu_percent": 100, "memory_mb": 1024}
        info = activation.resources_info(self.resources, small)
        self.assertTrue(info["exceeds_capacity"])
        self.assertEqual(info["effective"],
                         {"cpu_percent": 100, "memory_mb": 1024})
        self.assertIn("Warning:", activation.format_resources(info))
        self.write_marker()
        with self.assertRaises(activation.ActivationError):
            activation.enable(self.registry, self.policy, self.marker,
                              resources_path=self.resources, capacity=small)
        # Slice re-apply clamps to this server.
        activation.apply_resources(self.policy,
                                   resources_path=self.resources,
                                   capacity=small, slice_dropin=self.dropin)
        self.assertIn("MemoryMax=1024M", self.dropin.read_text())
        self.assertIn("CPUQuota=100%", self.dropin.read_text())

    def test_resources_cli(self):
        root = Path(self.tmp.name)
        argv = ["--root", str(root), "--policy", str(self.policy),
                "--resources", str(self.resources),
                "--slice-dropin", str(self.dropin)]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(activation.main(argv + ["resources"]), 0)
        self.assertIn("Current allocation: 1 core, 1024 MB", out.getvalue())
        self.assertIn("Minimum allocation: 0.25 core, 256 MB",
                      out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(activation.main(
                argv + ["set-resources", "--cpu-cores", "0.5",
                        "--memory-mb", "512"]), 0)
        self.assertEqual(activation.read_resources(self.resources),
                         {"cpu_percent": 50, "memory_mb": 512})
        # Empty side keeps the current value.
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(activation.main(
                argv + ["set-resources", "--memory-mb", "1GB"]), 0)
        self.assertEqual(activation.read_resources(self.resources),
                         {"cpu_percent": 50, "memory_mb": 1024})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(activation.main(
                argv + ["set-resources", "--cpu-cores", "0.1"]), 1)
        self.assertIn("below the minimum", err.getvalue())

    def test_cli_and_installer_wiring(self):
        menu = (ROOT / "scripts/moory").read_text()
        self.assertIn("test-execution) shift; test_execution_cli", menu)
        self.assertIn("12 'Allocate CPU & RAM'", menu)
        self.assertIn("11 'Turn on / off'", menu)
        self.assertIn("test_resources_menu", menu)
        self.assertIn("set-resources", menu)
        self.assertIn("test-broker.py --self-test", menu)
        self.assertIn("systemctl enable --now moory-test-broker", menu)
        for script in ("scripts/install.sh", "scripts/update.sh"):
            text = (ROOT / script).read_text()
            self.assertIn("/usr/local/lib/moory/test_activation.py", text)
            self.assertNotIn("test_activation.py\" --root", text)
        doc = (ROOT / "docs/TEST-EXECUTION-FA.md").read_text()
        self.assertIn("moory test-execution enable", doc)
        self.assertIn("set-resources 0.5 512", doc)
        self.assertIn("test-execution provision", doc)

    def test_atomic_rewrite_repairs_root_ownership(self):
        # Regression (real server): activation rollback rewrote
        # projects.json as root:root 640 and Moory crash-looped on
        # PermissionError.  Root rewrites must land root:moory 640
        # (and config/ root:moory 750) before the atomic replace.
        self.write_marker()
        chowns = []
        fake_group = grp.struct_group(("moory", "x", 4242, []))
        with unittest.mock.patch.object(
                activation.os, "geteuid", return_value=0), \
                unittest.mock.patch.object(
                    activation.grp, "getgrnam", return_value=fake_group), \
                unittest.mock.patch.object(
                    activation.os, "chown",
                    side_effect=lambda path, uid, gid:
                        chowns.append((str(path), uid, gid))):
            activation.enable(self.registry, self.policy, self.marker,
                              capacity=self.capacity)
            activation.disable(self.registry, self.policy)
        registry_chowns = [c for c in chowns
                           if c[0].endswith("projects.json")]
        self.assertTrue(registry_chowns)
        self.assertTrue(all(uid == 0 and gid == 4242
                            for _, uid, gid in registry_chowns))
        parent_chowns = [c for c in chowns
                         if c[0].endswith("config")]
        self.assertTrue(parent_chowns)
        policy_chowns = [c for c in chowns
                         if c[0].endswith("test-execution.json")]
        self.assertTrue(policy_chowns)

    def _extract_bash_function(self, menu, name):
        start = menu.index(f"{name}() {{")
        depth = 0
        for index in range(start, len(menu)):
            if menu[index] == "{":
                depth += 1
            elif menu[index] == "}":
                depth -= 1
                if depth == 0:
                    return menu[start:index + 1]
        raise AssertionError(f"function {name} not closed")

    def test_wait_for_health_retries_until_mcp_answers(self):
        # Scenario: health fails twice while MCP/broker start, then
        # passes -- activation must succeed, not roll back (the real
        # server failure).  Crash-loop (NRestarts jumping) fails fast.
        menu = (ROOT / "scripts/moory").read_text()
        function = self._extract_bash_function(menu, "wait_for_health")
        with tempfile.TemporaryDirectory() as tmp:
            counter = Path(tmp) / "count"
            health = Path(tmp) / "health.sh"
            health.write_text(
                "#!/usr/bin/env bash\n"
                f"n=$(cat {counter} 2>/dev/null || echo 0); "
                f"n=$((n+1)); echo $n > {counter}\n"
                "[ $n -ge 3 ] && { echo healthy; exit 0; }; "
                "echo starting; exit 1\n")
            health.chmod(0o755)
            script = (
                "SERVICE=moory; SECONDS=0\n"
                "systemctl() { case \"$*\" in *NRestarts*) echo 0;; "
                "*) return 1;; esac; }\n"
                "sleep() { SECONDS=$((SECONDS+1)); }\n"
                "error() { echo \"ERR $*\" >&2; }\n"
                f"MOORY_HEALTHCHECK={health} "
                "MOORY_ACTIVATION_HEALTH_TIMEOUT=60\n"
                + function + "\nwait_for_health\n")
            result = subprocess.run(["bash", "-c", script],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            # Human output: health detail goes to the log, not the
            # terminal, on success.
            self.assertNotIn("healthy", result.stdout)
            self.assertEqual(counter.read_text().strip(), "3")
            # Crash loop: NRestarts jumps by 2 -> fail fast, clear error.
            counter.write_text("0")
            script = script.replace("echo 0;;", "echo 5;;", 1)
            script = script.replace(
                "restarts_start=$(systemctl",
                "restarts_start=0; _unused=$(systemctl", 1)
            result = subprocess.run(["bash", "-c", script],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("did not pass", result.stderr)

    def test_rollback_proves_moory_healthy(self):
        menu = (ROOT / "scripts/moory").read_text()
        function = self._extract_bash_function(
            menu, "rollback_test_execution")
        base = (
            "SERVICE=moory; ROOT=/srv/moory\n"
            "systemctl() { echo \"systemctl $*\" >> \"$LOG\"; return 0; }\n"
            "python3() { echo \"python3 $*\" >> \"$LOG\"; return 0; }\n"
            "repair_test_config_ownership() { echo repair >> \"$LOG\"; }\n"
            "ok() { echo \"OK $*\"; }\n"
            "error() { echo \"ERR $*\" >&2; }\n")
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "log"
            for healthy, expected in ((True, 0), (False, 1)):
                log.write_text("")
                script = (
                    f"LOG={log}\n" + base
                    + f"wait_for_health() {{ return {0 if healthy else 1}; }}\n"
                    + function + "\nrollback_test_execution\n")
                result = subprocess.run(["bash", "-c", script],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, expected,
                                 result.stdout + result.stderr)
                calls = log.read_text()
                self.assertIn("disable --now moory-test-broker", calls)
                self.assertIn("disable", calls)
                self.assertIn("repair", calls)
                self.assertIn("restart moory", calls)
                if healthy:
                    self.assertIn("Rollback complete", result.stdout)
                else:
                    self.assertIn("could not prove", result.stderr)
                    self.assertIn("journalctl", result.stderr)

    def test_menu_reexecs_fresh_code_after_update(self):
        # Real-server regression: update (option 5) replaced
        # /usr/local/bin/moory on disk, but the already-running menu
        # process kept the old code, so option 11 in the same
        # session ran the pre-fix activation and rolled back with
        # the same 4 FAILED lines.  The menu must re-exec itself.
        menu = (ROOT / "scripts/moory").read_text()
        self.assertIn("5) run_update_and_reexec;;", menu)
        self.assertNotIn("5) /usr/local/lib/moory/update.sh; pause;;",
                         menu)
        function = self._extract_bash_function(
            menu, "run_update_and_reexec")
        with tempfile.TemporaryDirectory() as tmp:
            updater = Path(tmp) / "update.sh"
            updater.write_text("#!/usr/bin/env bash\necho updated\n")
            updater.chmod(0o755)
            fresh_menu = Path(tmp) / "moory"
            fresh_menu.write_text(
                "#!/usr/bin/env bash\necho fresh-menu-running\n")
            fresh_menu.chmod(0o755)
            script = (
                f"MOORY_UPDATER={updater}\n"
                f"MOORY_MENU_BIN={fresh_menu}\n"
                "pause() { echo paused; }\n"
                "error() { echo \"ERR $*\" >&2; }\n"
                + function + "\nrun_update_and_reexec\n"
                "echo stale-menu-still-running\n")
            result = subprocess.run(["bash", "-c", script],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("updated", result.stdout)
            self.assertIn("fresh-menu-running", result.stdout)
            self.assertNotIn("stale-menu-still-running", result.stdout)

    def test_activation_maturity_wiring(self):
        menu = (ROOT / "scripts/moory").read_text()
        # ensure_layout: traversal 711 kept, registry always repaired.
        self.assertIn('install -d -o moory -g moory -m 711 "$ROOT"', menu)
        self.assertIn('chown root:moory "$PROJECTS_FILE"', menu)
        # Lock, polled health, proven rollback on every failure path.
        self.assertIn("flock -n 9", menu)
        self.assertIn("wait_for_health", menu)
        self.assertGreaterEqual(menu.count("rollback_test_execution"), 4)
        self.assertNotIn(
            "if ! /usr/local/lib/moory/healthcheck.sh; then", menu)
        health = (ROOT / "scripts/healthcheck.sh").read_text()
        self.assertIn("runuser -u moory -- test -r", health)
        self.assertIn("projects registry is not readable by moory", health)
        self.assertIn("test execution policy is not valid JSON", health)
        for script in ("scripts/install.sh", "scripts/update.sh"):
            text = (ROOT / script).read_text()
            self.assertIn("operator_file", text, script)
            self.assertIn('chown root:moory "$operator_file"', text, script)
        update = (ROOT / "scripts/update.sh").read_text()
        self.assertLess(update.index("systemctl daemon-reload\n"
                                     "if systemctl is-enabled"),
                        update.rindex("systemctl restart moory-test-broker"))
        restore = (ROOT / "scripts/restore.sh").read_text()
        self.assertIn("wait_healthy", restore)
        self.assertIn("Rollback complete: previous registry", restore)


    def test_detection_and_provisioning_reuse(self):
        # A generic Python project (not on any old allowlist) is
        # detected, provisioned with its declared dependencies only,
        # reused while the fingerprint is unchanged, and enabled.
        registry = json.loads(self.registry.read_text())
        repo = Path(self.tmp.name) / "repos/wg-gaming-panel"
        (repo / "build.gradle.kts").unlink()
        (repo / "tests").mkdir()
        (repo / "tests/test_panel.py").write_text("")
        (repo / "requirements.txt").write_text(
            "# comment\nrequests>=2\n--index-url http://evil.example\n")
        (repo / "pyproject.toml").write_text(
            '[project]\nname = "panel"\n'
            'dependencies = ["flask>=3"]\n')
        self.registry.write_text(json.dumps(registry))
        detected = {item["project"]: item for item in
                    activation.detect_projects(self.registry)}
        panel = detected["wg-gaming-panel"]
        self.assertTrue(panel["python_tests"])
        self.assertEqual(panel["venv"], "wg-gaming-panel")
        self.assertEqual(panel["dependencies"],
                         ["requests>=2", "flask>=3"])
        self.assertTrue(panel["warnings"])
        calls = []

        def fake_runner(cmd):
            calls.append(cmd)
            target = Path(cmd[-1]) if "venv" in cmd else None
            if target is not None and cmd[-2] != "--python":
                (target / "bin").mkdir(parents=True)
                (target / "bin/python").write_text("#!/bin/sh\n")
                (target / "pyvenv.cfg").write_text("home = /usr/bin\n")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        outcome = activation.provision_projects(
            self.registry, runner=fake_runner)["provisioned"]
        panel_outcome = [item for item in outcome
                         if item["project"] == "wg-gaming-panel"][0]
        self.assertEqual(panel_outcome["status"], "created")
        install_cmd = [cmd for cmd in calls if "install" in cmd][0]
        self.assertIn("requests>=2", install_cmd)
        self.assertNotIn("http://evil.example", " ".join(install_cmd))
        # Second run: fingerprint unchanged -> reused, no new install.
        calls.clear()
        outcome = activation.provision_projects(
            self.registry, runner=fake_runner)["provisioned"]
        panel_outcome = [item for item in outcome
                         if item["project"] == "wg-gaming-panel"][0]
        self.assertEqual(panel_outcome["status"], "reused")
        self.assertEqual(calls, [])
        self.write_marker()
        result = activation.enable(self.registry, self.policy,
                                   self.marker, capacity=self.capacity)
        self.assertIn("wg-gaming-panel", result["projects"])
        profile = json.loads(self.registry.read_text())[
            "wg-gaming-panel"]["test_profiles"]["python-unit"]
        self.assertEqual(profile["venv"], "wg-gaming-panel")
        self.assertFalse(profile["selectors_required"])

    def test_provision_real_venv_for_dependency_free_project(self):
        # End-to-end mechanism proof: a real venv is created and its
        # interpreter runs the project's test file.
        registry = json.loads(self.registry.read_text())
        repo = Path(self.tmp.name) / "repos/plain"
        (repo / "tests").mkdir(parents=True)
        (repo / "tests/test_plain.py").write_text(
            "import unittest\n"
            "class Plain(unittest.TestCase):\n"
            "    def test_ok(self): self.assertTrue(True)\n")
        registry["plain"] = {"repo": "owner/plain", "branch": "main",
                             "path": str(repo)}
        self.registry.write_text(json.dumps(registry))
        outcome = activation.provision_projects(self.registry)[
            "provisioned"]
        plain = [item for item in outcome
                 if item["project"] == "plain"][0]
        self.assertEqual(plain["status"], "created")
        python = Path(self.tmp.name) / "test-venvs/plain/bin/python"
        run = subprocess.run(
            [str(python), "-m", "unittest", "tests.test_plain"],
            cwd=repo, capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 0, run.stderr)


if __name__ == "__main__":
    unittest.main()
