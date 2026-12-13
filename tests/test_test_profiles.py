"""Phase 2b PR-2B1: profile schema + moory:execute scope.  No execution."""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src/moory"))
import identity as ident  # noqa: E402
import oauth as oauth_mod  # noqa: E402
import test_profiles as tp  # noqa: E402


class ProfileSchemaTests(unittest.TestCase):
    def test_venv_identifier_and_selectors_required(self):
        profile = tp.python_unit_profile(
            venv="dv_bot", selectors_required=True)
        self.assertEqual(profile["venv"], "dv_bot")
        self.assertEqual(profile["default_args"], [])
        with self.assertRaises(tp.ProfileError):
            tp.expand_argv(profile, [], "/venv/bin/python")
        argv = tp.expand_argv(profile, ["tests/test_a.py"],
                              "/venv/bin/python")
        self.assertEqual(argv[:4],
                         ["/venv/bin/python", "-m", "unittest", "-v"])
        for bad in ("/etc/passwd", "../x", "a/b", "UPPER"):
            with self.assertRaises(tp.ProfileError):
                tp.python_unit_profile(venv=bad)

    def test_absent_and_disabled_defaults(self):
        self.assertEqual(tp.validate_test_profiles(None), {})
        self.assertEqual(tp.validate_test_profiles({}), {})
        profile = tp.python_unit_profile()
        self.assertFalse(profile["enabled"])
        self.assertEqual(profile["network"], "none")
        self.assertEqual(profile["memory_mb"], 1024)
        self.assertEqual(profile["cpu_percent"], 100)
        self.assertEqual(profile["timeout_seconds"], 300)

    def test_caps_are_hard(self):
        base = tp.python_unit_profile()
        for key, over in (("timeout_seconds", 301), ("tasks_max", 257),
                          ("output_bytes", 1_000_001), ("memory_mb", 0),
                          ("memory_mb", 255), ("cpu_percent", 24),
                          ("memory_mb", tp.MAX_MEMORY_MB + 1),
                          ("cpu_percent", tp.MAX_CPU_PERCENT + 1),
                          ("timeout_seconds", True)):
            raw = {**base, key: over}
            with self.assertRaises(tp.ProfileError, msg=f"{key}={over}"):
                tp.validate_profile("python-unit", raw)
        # Above the default is the operator's allocation decision, not
        # a schema error; the broker clamps to allocation + capacity.
        bigger = tp.python_unit_profile(cpu_percent=150, memory_mb=2048)
        self.assertEqual(bigger["cpu_percent"], 150)
        self.assertEqual(bigger["memory_mb"], 2048)

    def test_resource_allocation_bounds_and_parsing(self):
        capacity = {"cpu_cores": 2, "cpu_percent": 200, "memory_mb": 4096}
        self.assertEqual(
            tp.validate_resources(50, 512, capacity),
            {"cpu_percent": 50, "memory_mb": 512})
        self.assertEqual(tp.validate_resources(25, 256, capacity),
                         {"cpu_percent": 25, "memory_mb": 256})
        self.assertEqual(tp.validate_resources(200, 4096, capacity),
                         {"cpu_percent": 200, "memory_mb": 4096})
        for cpu, memory in ((24, 512), (50, 255), (201, 512), (50, 4097),
                            (0, 512), (50, 0)):
            with self.assertRaises(tp.ProfileError, msg=f"{cpu}/{memory}"):
                tp.validate_resources(cpu, memory, capacity)
        self.assertEqual(tp.parse_cpu_cores("0.5"), 50)
        self.assertEqual(tp.parse_cpu_cores("0.25"), 25)
        self.assertEqual(tp.parse_cpu_cores("1.5"), 150)
        self.assertEqual(tp.parse_cpu_cores("2"), 200)
        for bad in ("", "abc", "0.333", "-1x", "nan", "inf"):
            with self.assertRaises(tp.ProfileError, msg=bad):
                tp.parse_cpu_cores(bad)
        self.assertEqual(tp.parse_memory_mb("512"), 512)
        self.assertEqual(tp.parse_memory_mb("512MB"), 512)
        self.assertEqual(tp.parse_memory_mb("1GB"), 1024)
        self.assertEqual(tp.parse_memory_mb("0.5GB"), 512)
        for bad in ("", "abc", "1.5", "512XB"):
            with self.assertRaises(tp.ProfileError, msg=bad):
                tp.parse_memory_mb(bad)

    def test_effective_resources_is_lowest_of_three(self):
        capacity = {"cpu_cores": 2, "cpu_percent": 200, "memory_mb": 4096}
        profile = tp.python_unit_profile(cpu_percent=150, memory_mb=2048)
        self.assertEqual(
            tp.effective_resources(
                profile, {"cpu_percent": 50, "memory_mb": 512}, capacity),
            {"cpu_percent": 50, "memory_mb": 512})
        small = {"cpu_cores": 1, "cpu_percent": 100, "memory_mb": 1024}
        self.assertEqual(
            tp.effective_resources(
                profile, {"cpu_percent": 200, "memory_mb": 4096}, small),
            {"cpu_percent": 100, "memory_mb": 1024})
        detected = tp.server_capacity()
        self.assertGreaterEqual(detected["cpu_cores"], 1)
        self.assertEqual(detected["cpu_percent"],
                         detected["cpu_cores"] * 100)
        self.assertGreater(detected["memory_mb"], 0)

    def test_repo_cannot_define_command_or_network_or_env(self):
        base = tp.python_unit_profile()
        bad = [
            {**base, "argv": ["./run-tests.sh"]},
            {**base, "argv": ["/bin/sh", "-c", "id"]},
            {**base, "argv": ["{python}", "-c", "import os"] , "default_args": []},
            {**base, "network": "host"},
            {**base, "env": {"LD_PRELOAD": "/tmp/x.so"}},
            {**base, "env": {"GITHUB_TOKEN": "x"}},
            {**base, "env": {"PYTHONSTARTUP": "/tmp/x.py"}},
            {**base, "pythonpath": ["../outside"]},
            {**base, "pythonpath": ["/etc"]},
            {**base, "surprise": True},
            {**base, "enabled": "yes"},
        ]
        # The -c case has no {selectors} and no default_args: rejected.
        for raw in bad:
            with self.assertRaises(tp.ProfileError, msg=str(raw)[:80]):
                tp.validate_profile("python-unit", raw)
        with self.assertRaises(tp.ProfileError):
            tp.validate_profile("Bad Id!", base)
        with self.assertRaises(tp.ProfileError):
            tp.validate_test_profiles({f"p{i}": base for i in range(9)})

    def test_selector_validation(self):
        self.assertEqual(tp.validate_selectors(["tests/test_a.py"]),
                         ["tests/test_a.py"])
        self.assertEqual(tp.selector_to_module("tests/test_a.py"), "tests.test_a")
        for bad in (["../test_a.py"], ["/abs/test_a.py"], ["tests/helper.py"],
                    ["-v"], ["tests/test_a.py;id"], ["tests/*.py"],
                    ["tests//test_a.py"], ["tests/test_a.py"] * 2,
                    ["tests/test_a.py"] * 65, "tests/test_a.py"):
            with self.assertRaises(tp.ProfileError, msg=str(bad)):
                tp.validate_selectors(bad)

    def test_expand_argv(self):
        profile = tp.python_unit_profile(enabled=True)
        self.assertEqual(
            tp.expand_argv(profile, ["tests/test_a.py"], "/opt/venv/bin/python"),
            ["/opt/venv/bin/python", "-m", "unittest", "-v", "tests.test_a"])
        self.assertEqual(
            tp.expand_argv(profile, [], "/usr/bin/python3"),
            ["/usr/bin/python3", "-m", "unittest", "discover", "-v",
             "-s", "tests", "-p", "test_*.py"])

    def test_summary_hides_argv_and_env(self):
        summary = tp.profile_summary({"python-unit": tp.python_unit_profile()})
        self.assertFalse(summary["python-unit"]["enabled"])
        self.assertNotIn("argv", summary["python-unit"])
        self.assertNotIn("env", summary["python-unit"])


class ExecuteScopeTests(unittest.TestCase):
    def test_execute_never_implied(self):
        for scopes in (["moory:read"], ["moory:write"], ["moory:admin"],
                       ["moory:read", "moory:write", "moory:admin"]):
            who = ident.Identity(agent_id="x", scopes=scopes)
            self.assertFalse(who.has_scope("moory:execute"), scopes)
        legacy = ident.legacy_identity()
        self.assertTrue(legacy.has_scope("moory:admin"))
        self.assertFalse(legacy.has_scope("moory:execute"))
        granted = ident.Identity(
            agent_id="muse", scopes=["moory:read", "moory:write", "moory:execute"])
        self.assertTrue(granted.has_scope("moory:execute"))
        read_only = ident.Identity(
            agent_id="chatgpt", scopes=["moory:read", "moory:execute"],
            read_only=True)
        self.assertFalse(read_only.has_scope("moory:execute"))

    def test_static_token_can_be_granted_execute_explicitly(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ident.IdentityStore(Path(tmp) / "identities.json")
            _, token = store.create(
                "muse", scopes=["moory:read", "moory:execute"],
                projects=["dv-moory"])
            who = store.authenticate(token)
            self.assertTrue(who.has_scope("moory:execute"))
            with self.assertRaises(ValueError):
                store.create("bad", scopes=["moory:root"], projects=["*"])

    def test_oauth_never_issues_or_carries_execute(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = oauth_mod.OAuthStore(Path(tmp) / "oauth.json")
            issued = store.issue_tokens(
                "client", "chatgpt",
                ["moory:read", "moory:execute", "moory:admin"],
                "https://example.test/mcp")
            self.assertEqual(issued["scope"], "moory:read")
            who = store.authenticate_access(
                issued["access_token"], "https://example.test/mcp")
            self.assertTrue(who.read_only)
            self.assertFalse(who.has_scope("moory:execute"))
            # Even a poisoned stored record is stripped on authenticate.
            def poison(data):
                for record in data["access"].values():
                    record["scopes"] = ["moory:read", "moory:execute"]
            store.mutate(poison)
            who = store.authenticate_access(
                issued["access_token"], "https://example.test/mcp")
            self.assertEqual(who.scopes, ["moory:read"])
            self.assertFalse(who.has_scope("moory:execute"))


class ServerProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "config").mkdir()
        (root / "logs").mkdir()
        (root / "repos" / "demo").mkdir(parents=True)
        registry = {"demo": {
            "repo": "owner/demo", "branch": "main",
            "path": str(root / "repos" / "demo"),
            "test_profiles": {"python-unit": tp.python_unit_profile()},
        }}
        (root / "config/projects.json").write_text(json.dumps(registry))
        with patch.dict(os.environ, {"MOORY_ROOT": str(root)}):
            spec = importlib.util.spec_from_file_location(
                "moory_profiles_server", ROOT / "src/moory/server.py")
            cls.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.m)
        cls.root = root

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_registry_profiles_loaded_and_summarized(self):
        profile = self.m.PROJECTS["demo"]["test_profiles"]["python-unit"]
        self.assertFalse(profile["enabled"])
        listed = self.m.list_projects()["demo"]
        self.assertFalse(listed["test_profiles"]["python-unit"]["enabled"])
        self.assertNotIn("argv", listed["test_profiles"]["python-unit"])

    def test_job_tools_require_execute_scope(self):
        for name in ("run_tests", "test_job_status", "cancel_test_job"):
            self.assertEqual(self.m._required_scope(name), "moory:execute")
            self.assertFalse(self.m._is_read_tool(name))
            writer = ident.Identity(agent_id="w", scopes=["moory:write"])
            admin = ident.Identity(agent_id="a", scopes=["moory:admin"])
            runner = ident.Identity(agent_id="r", scopes=["moory:execute"])
            self.assertFalse(self.m._identity_tool_allowed(name, writer))
            self.assertFalse(self.m._identity_tool_allowed(name, admin))
            self.assertTrue(self.m._identity_tool_allowed(name, runner))

    def test_invalid_registry_profile_rejected_loudly(self):
        registry = {"demo": {
            "repo": "owner/demo", "branch": "main",
            "path": str(self.root / "repos" / "demo"),
            "test_profiles": {"python-unit": {
                **tp.python_unit_profile(), "memory_mb": 128}},
        }}
        (self.root / "config/projects.json").write_text(json.dumps(registry))
        try:
            with self.assertRaises(ValueError):
                self.m.load_projects()
        finally:
            registry["demo"]["test_profiles"] = {
                "python-unit": tp.python_unit_profile()}
            (self.root / "config/projects.json").write_text(json.dumps(registry))


class OperatorScriptTests(unittest.TestCase):
    def test_reregister_preserves_profiles_and_updater_copies_module(self):
        menu = (ROOT / "scripts/moory").read_text()
        self.assertIn("previous.get('test_profiles')", menu)
        for script in ("scripts/install.sh", "scripts/update.sh"):
            text = (ROOT / script).read_text()
            self.assertIn("test_profiles.py", text, script)


if __name__ == "__main__":
    unittest.main()
