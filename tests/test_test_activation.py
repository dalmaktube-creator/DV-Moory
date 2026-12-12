"""Phase 2b PR-2B4: limited activation (dv-moory/dv-lab only)."""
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
        result = activation.enable(self.registry, self.policy, self.marker)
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

    def test_cli_and_installer_wiring(self):
        menu = (ROOT / "scripts/moory").read_text()
        self.assertIn("test-execution) shift; test_execution_cli", menu)
        self.assertIn("test-broker.py --self-test", menu)
        self.assertIn("systemctl enable --now moory-test-broker", menu)
        for script in ("scripts/install.sh", "scripts/update.sh"):
            text = (ROOT / script).read_text()
            self.assertIn("/usr/local/lib/moory/test_activation.py", text)
            self.assertNotIn("test_activation.py\" --root", text)
        doc = (ROOT / "docs/TEST-EXECUTION-FA.md").read_text()
        self.assertIn("moory test-execution enable", doc)
        self.assertIn("dv-moory", doc)


if __name__ == "__main__":
    unittest.main()
