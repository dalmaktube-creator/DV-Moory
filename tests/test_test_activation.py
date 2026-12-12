"""Phase 2b PR-2B4: limited activation (dv-moory/dv-lab only)."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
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
        registry = {
            name: {"repo": f"owner/{name}", "branch": "main",
                   "path": f"/srv/moory/repos/{name}"}
            for name in ("dv-moory", "dv-lab", "wg-gaming-panel")
        }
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

    def test_enable_only_allowed_projects_with_hard_caps(self):
        self.write_marker()
        with self.assertRaises(activation.ActivationError):
            activation.enable(self.registry, self.policy, self.marker,
                              projects=["wg-gaming-panel"])
        with self.assertRaises(activation.ActivationError):
            activation.enable(self.registry, self.policy, self.marker,
                              projects=["dv_bot"])
        result = activation.enable(self.registry, self.policy, self.marker,
                                   capacity=self.capacity)
        self.assertEqual(result["projects"], ["dv-moory", "dv-lab"])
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

    def test_set_resources_persists_and_rewrites_profiles(self):
        self.write_marker()
        activation.enable(self.registry, self.policy, self.marker,
                          capacity=self.capacity)
        result = activation.set_resources(
            self.registry, self.policy, 50, 512,
            resources_path=self.resources, capacity=self.capacity,
            slice_dropin=self.dropin)
        self.assertEqual(result["updated_projects"],
                         ["dv-moory", "dv-lab"])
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
        self.assertIn("dv-moory", doc)


if __name__ == "__main__":
    unittest.main()
