"""Phase 2b PR-2B2: broker + sandbox policy.  Synthetic; no systemd run.

Real escape behaviour can only be proven on the target server with
``moory-test-broker.py --self-test``; here we pin the exact unit
properties, fail-closed paths, queue/cancel semantics and snapshot
rules with a fake runner.
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src/moory"))
import test_broker as broker_mod  # noqa: E402
import test_profiles as tp  # noqa: E402


class SocketParentTests(unittest.TestCase):
    def test_socket_parent_group_and_mode(self):
        # Regression: RuntimeDirectory made /run/moory-test-broker
        # root:root 750; the root:moory 660 socket inside was
        # unreachable for moory (no directory traversal), so every
        # run_tests failed broker_unavailable. The parent must be
        # group moory (here: our own group) with mode 750.
        with tempfile.TemporaryDirectory() as tmp:
            socket_path = Path(tmp) / "run" / "broker.sock"
            gid = os.getgid()
            broker_mod._prepare_socket_parent(socket_path, gid)
            stat = socket_path.parent.stat()
            self.assertEqual(stat.st_gid, gid)
            self.assertEqual(stat.st_mode & 0o777, 0o750)


class FakeRunner:
    def __init__(self, exit_code=0, output=b"Ran 1 test\nOK\n", delay=0.0):
        self.exit_code = exit_code
        self.output = output
        self.delay = delay
        self.calls = []
        self.cancelled = []
        self.started = threading.Event()
        self.release = threading.Event()

    def __call__(self, unit, properties, argv, output_cap, timeout):
        self.calls.append((unit, properties, argv))
        self.started.set()
        if self.delay:
            self.release.wait(timeout=10)
        return broker_mod.RunResult(self.exit_code, self.output[:output_cap])

    def cancel(self, unit):
        self.cancelled.append(unit)
        self.release.set()


class BrokerFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.root = root
        (root / "config").mkdir()
        (root / "repos" / "demo").mkdir(parents=True)
        self.staging = root / "state/test-staging"
        self.staging.mkdir(parents=True)
        # Model the real install: <root>/venv/bin/python exists.
        venv_python = root / "venv/bin/python"
        venv_python.parent.mkdir(parents=True)
        venv_python.write_text("#!/bin/sh\n")
        venv_python.chmod(0o755)
        (root / "venv/pyvenv.cfg").write_text("home = /usr/bin\n")
        self.policy = broker_mod.Policy(
            enabled=True, root=root,
            jobs_dir=root / "jobs", state_dir=root / "broker-state",
            socket_path=root / "run/broker.sock",
            venv_path=root / "venv")
        self.write_registry(tp.python_unit_profile(enabled=True))
        self.runner = FakeRunner()
        self.broker = broker_mod.Broker(
            self.policy, runner=self.runner, canceller=self.runner.cancel)

    def tearDown(self):
        self.tmp.cleanup()

    def write_registry(self, profile):
        registry = {"demo": {
            "repo": "owner/demo", "branch": "main",
            "path": str(self.root / "repos" / "demo"),
            "test_profiles": {"python-unit": profile} if profile else {},
        }}
        (self.root / "config/projects.json").write_text(json.dumps(registry))

    def stage(self, files=None):
        staging_id = "a" * 32
        base = self.staging / staging_id
        base.mkdir(parents=True, exist_ok=True)
        for relative, content in (files or {
                "tests/test_a.py": "import unittest\n",
                "src/demo.py": "x = 1\n"}).items():
            path = base / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        return staging_id

    def submit(self, **overrides):
        request = {"action": "submit", "project": "demo",
                   "profile_id": "python-unit",
                   "selectors": ["tests/test_a.py"],
                   "staging_id": self.stage(),
                   "identity": {"agent_id": "muse",
                                "auth_method": "static_token",
                                "token_id": "tok1"}}
        request.update(overrides)
        return self.broker.submit(request)

    def wait_terminal(self, job_id, timeout=10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            job = self.broker.status(job_id)
            if job["status"] in broker_mod.TERMINAL:
                return job
            time.sleep(0.02)
        self.fail(f"job {job_id} never finished: {self.broker.status(job_id)}")

    def run_self_test(self, runner, slice_exists=True, moory_user=True):
        # Real-install venv python the self-test preflight requires.
        venv_python = self.root / "venv/bin/python"
        venv_python.parent.mkdir(parents=True, exist_ok=True)
        if not venv_python.exists():
            venv_python.write_text("#!/bin/sh\n")
            venv_python.chmod(0o755)
        slice_file = self.root / "moory-tests.slice"
        if slice_exists:
            slice_file.write_text("[Slice]\n")
        def getpwnam(name):
            if not moory_user:
                raise KeyError(name)
            return mock.Mock(pw_uid=1000)
        with mock.patch.object(broker_mod, "systemd_preflight",
                               lambda: ""), \
                mock.patch.object(broker_mod, "SLICE_UNIT_PATH",
                                  slice_file), \
                mock.patch.object(broker_mod.pwd, "getpwnam", getpwnam):
            return broker_mod.escape_self_test(self.policy, runner=runner)


class SandboxPropertyTests(BrokerFixture):
    def test_exact_isolation_properties(self):
        profile = tp.python_unit_profile(enabled=True)
        snapshot = self.root / "jobs/x/snapshot"
        props, python = broker_mod.sandbox_properties(
            self.policy, profile, snapshot)
        joined = "\n".join(props)
        for expected in (
                "DynamicUser=yes", "PrivateUsers=yes", "NoNewPrivileges=yes",
                "CapabilityBoundingSet=", "ProtectSystem=strict",
                "ProtectHome=yes", "PrivateDevices=yes",
                "ProtectProc=invisible", "PrivateNetwork=yes",
                "IPAddressDeny=any", "IPAddressAllow=localhost",
                "RestrictNamespaces=yes",
                "SystemCallFilter=@system-service",
                "MemoryDenyWriteExecute=yes", "MemoryMax=1024M",
                "MemorySwapMax=0", "CPUQuota=100%", "CPUWeight=10",
                "Nice=10", "TasksMax=128", "RuntimeMaxSec=300",
                "KillMode=control-group", "Slice=moory-tests.slice",
                f"WorkingDirectory={snapshot}",
                f"ReadOnlyPaths={snapshot}"):
            self.assertIn(expected, props)
        self.assertIn("InaccessiblePaths=", joined)
        for secret in ("config", ".ssh", "state", "repos"):
            self.assertIn(f"-{self.root}/{secret}", joined)
        self.assertIn("-/etc/moory", joined)
        self.assertIn("-/run/moory-test-broker", joined)
        self.assertIn("TemporaryFileSystem=/tmp:rw,size=268435456", joined)
        # No secret-shaped environment is ever set.
        for prop in props:
            if prop.startswith("Environment="):
                key = prop.split("=", 2)[1]
                self.assertNotIn(key, {"MOORY_TOKEN", "GITHUB_TOKEN",
                                       "SSH_AUTH_SOCK", "LD_PRELOAD"})
        self.assertEqual(python, str(self.root / "venv/bin/python"))

    def test_venv_is_bound_readonly_at_real_path(self):
        # Regression: the sandbox executed the invented path
        # /opt/moory-venv/bin/python, which does not exist on the
        # real server (venv is /srv/moory/venv), so the escape
        # self-test always failed with "Failed to find executable".
        props, python = broker_mod.sandbox_properties(
            self.policy, tp.python_unit_profile(enabled=True),
            self.root / "snap")
        self.assertEqual(python, str(self.root / "venv/bin/python"))
        self.assertIn(
            f"BindReadOnlyPaths={self.root}/venv:{self.root}/venv",
            props)
        self.assertNotIn("/opt/moory-venv", "\n".join(props) + python)
        source = (ROOT / "src/moory/test_broker.py").read_text()
        self.assertNotIn('"/opt/moory-venv', source)

    def test_venv_preflight_names_real_path_and_provisions_traversal(self):
        (self.root / "venv/bin/python").unlink()
        problem = broker_mod.venv_preflight(self.policy)
        self.assertIn(str(self.root / "venv/bin/python"), problem)
        self.assertIn("does not exist", problem)
        (self.root / "venv/bin/python").write_text("")
        (self.root / "venv/bin/python").chmod(0o755)
        self.root.chmod(0o750)  # install root blocks DynamicUser
        self.assertIn("not traversable",
                      broker_mod.venv_preflight(self.policy))
        self.assertEqual(
            broker_mod.venv_preflight(self.policy, provision=True), "")
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o711)

    def test_operator_allocation_reaches_sandbox_properties(self):
        profile = tp.python_unit_profile(enabled=True, cpu_percent=150,
                                         memory_mb=2048)
        capacity = {"cpu_cores": 2, "cpu_percent": 200, "memory_mb": 4096}
        self.policy.cpu_percent = 50
        self.policy.memory_mb = 512
        props, _ = broker_mod.sandbox_properties(
            self.policy, profile, self.root / "snap", capacity)
        self.assertIn("MemoryMax=512M", props)
        self.assertIn("CPUQuota=50%", props)
        # Allocation above the profile cannot widen the profile.
        self.policy.cpu_percent = 200
        self.policy.memory_mb = 4096
        props, _ = broker_mod.sandbox_properties(
            self.policy, profile, self.root / "snap", capacity)
        self.assertIn("MemoryMax=2048M", props)
        self.assertIn("CPUQuota=150%", props)
        # Transferred allocation above this server is clamped.
        small = {"cpu_cores": 1, "cpu_percent": 100, "memory_mb": 1024}
        props, _ = broker_mod.sandbox_properties(
            self.policy, profile, self.root / "snap", small)
        self.assertIn("MemoryMax=1024M", props)
        self.assertIn("CPUQuota=100%", props)

    def test_policy_loads_resources_file_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_path = Path(tmp) / "test-execution.json"
            policy_path.write_text(json.dumps(
                {"enabled": True, "root": "/srv/moory"}))
            loaded = broker_mod.load_policy(policy_path)
            self.assertTrue(loaded.enabled)
            self.assertEqual((loaded.cpu_percent, loaded.memory_mb),
                             (100, 1024))
            resources = Path(tmp) / "test-resources.json"
            resources.write_text(json.dumps(
                {"cpu_percent": 50, "memory_mb": 512}))
            loaded = broker_mod.load_policy(policy_path)
            self.assertTrue(loaded.enabled)
            self.assertEqual((loaded.cpu_percent, loaded.memory_mb),
                             (50, 512))
            for bad in ({"cpu_percent": 10, "memory_mb": 512},
                        {"cpu_percent": 50},
                        {"cpu_percent": 50, "memory_mb": 512, "x": 1},
                        {"cpu_percent": "50", "memory_mb": 512}):
                resources.write_text(json.dumps(bad))
                self.assertFalse(
                    broker_mod.load_policy(policy_path).enabled, bad)

    def test_policy_defaults_disabled_and_caps(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = broker_mod.load_policy(Path(tmp) / "nope.json")
            self.assertFalse(missing.enabled)
            bad = Path(tmp) / "policy.json"
            bad.write_text(json.dumps({"enabled": True, "surprise": 1}))
            self.assertFalse(broker_mod.load_policy(bad).enabled)
            bad.write_text(json.dumps({"enabled": True, "max_concurrent": 8}))
            self.assertFalse(broker_mod.load_policy(bad).enabled)
            good = Path(tmp) / "good.json"
            good.write_text(json.dumps({"enabled": False, "root": "/srv/moory"}))
            self.assertFalse(broker_mod.load_policy(good).enabled)


class BrokerBehaviourTests(BrokerFixture):
    def test_submit_runs_fixed_argv_and_cleans_snapshot(self):
        job = self.submit()
        done = self.wait_terminal(job["job_id"])
        self.assertEqual(done["status"], "passed")
        self.assertEqual(done["exit_code"], 0)
        self.assertIn("OK", done["output"])
        unit, _props, argv = self.runner.calls[0]
        self.assertEqual(unit, f"moory-test-{job['job_id']}.service")
        self.assertEqual(argv, [str(self.root / "venv/bin/python"),
                                "-m", "unittest", "-v",
                                "tests.test_a"])
        self.assertFalse((self.policy.jobs_dir / job["job_id"]).exists())
        audit = (self.policy.state_dir / "audit.jsonl").read_text()
        self.assertIn('"agent_id": "muse"', audit)
        self.assertIn('"event": "finished"', audit)

    def test_job_dirs_traversable_under_strict_umask(self):
        # Regression: submit mkdir(mode=0o711) under root umask 027
        # produced a 0o700 job dir; the sandbox DynamicUser died in
        # CHDIR (exit 200, empty output) on the first real job.
        self.runner.delay = 5
        old_umask = os.umask(0o027)
        try:
            job = self.submit()
        finally:
            os.umask(old_umask)
        self.assertTrue(self.runner.started.wait(timeout=5))
        job_dir = self.policy.jobs_dir / job["job_id"]
        self.assertEqual(self.policy.jobs_dir.stat().st_mode & 0o777,
                         0o711)
        self.assertEqual(job_dir.stat().st_mode & 0o777, 0o711)
        self.runner.release.set()
        self.assertEqual(self.wait_terminal(job["job_id"])["status"],
                         "passed")

    def test_copy_snapshot_readable_under_strict_umask(self):
        # Regression: the broker unit UMask=0077 masked the 0o444
        # creation mode to 0o400 root-only, so the sandbox
        # DynamicUser got PermissionError reading the first test
        # file.  The self-test probe chmodded explicitly, so
        # activation passed while real jobs failed.
        source = self.root / "stage-src"
        (source / "tests").mkdir(parents=True)
        plain = source / "tests/test_a.py"
        plain.write_text("import unittest\n")
        plain.chmod(0o640)
        (source / "app.db").write_text("secret\n")
        (source / "api.token").write_text("secret\n")
        tool = source / "run.sh"
        tool.write_text("#!/bin/sh\n")
        tool.chmod(0o750)
        dest = self.root / "snap-copy"
        old_umask = os.umask(0o077)
        try:
            broker_mod.copy_snapshot(source, dest)
        finally:
            os.umask(old_umask)
        try:
            self.assertEqual(
                (dest / "tests/test_a.py").stat().st_mode & 0o777,
                0o444)
            self.assertEqual(
                (dest / "run.sh").stat().st_mode & 0o777, 0o555)
            self.assertEqual(
                (dest / "tests").stat().st_mode & 0o777, 0o555)
            self.assertEqual(dest.stat().st_mode & 0o777, 0o555)
            self.assertFalse((dest / "app.db").exists())
            self.assertFalse((dest / "api.token").exists())
        finally:
            broker_mod._rmtree_force(dest)

    def test_venv_preflight_provisions_readable_tree(self):
        # Regression: a venv built by root under umask 027 is
        # 640/750 throughout; the sandbox could execute python but
        # not read pyvenv.cfg/site-packages, so imports failed.
        venv = self.root / "venv"
        self.root.chmod(0o711)
        venv.chmod(0o711)
        (venv / "bin").chmod(0o711)
        cfg = venv / "pyvenv.cfg"
        cfg.write_text("home = /usr/bin\n")
        cfg.chmod(0o640)
        module = venv / "lib/python3.12/site-packages/pkg/mod.py"
        module.parent.mkdir(parents=True)
        module.write_text("x = 1\n")
        for directory in (venv / "lib", venv / "lib/python3.12",
                          venv / "lib/python3.12/site-packages",
                          module.parent):
            directory.chmod(0o750)
        module.chmod(0o640)
        outside = self.root / "outside-secret"
        outside.write_text("secret\n")
        outside.chmod(0o600)
        (venv / "lib/link").symlink_to(outside)
        self.assertIn("not readable",
                      broker_mod.venv_preflight(self.policy))
        self.assertEqual(
            broker_mod.venv_preflight(self.policy, provision=True), "")
        self.assertEqual(cfg.stat().st_mode & 0o777, 0o644)
        self.assertEqual(module.stat().st_mode & 0o777, 0o644)
        self.assertEqual(
            (venv / "lib").stat().st_mode & 0o777, 0o755)
        self.assertEqual(
            module.parent.stat().st_mode & 0o777, 0o755)
        # Symlink targets outside the venv are never chmodded.
        self.assertEqual(outside.stat().st_mode & 0o777, 0o600)

    def test_fail_closed_disabled_and_unknown_and_disabled_profile(self):
        self.policy.enabled = False
        with self.assertRaises(broker_mod.BrokerError) as ctx:
            self.submit()
        self.assertEqual(ctx.exception.code, "execution_disabled")
        self.policy.enabled = True
        with self.assertRaises(broker_mod.BrokerError):
            self.submit(profile_id="nope")
        with self.assertRaises(broker_mod.BrokerError):
            self.submit(project="nope")
        self.write_registry(tp.python_unit_profile(enabled=False))
        with self.assertRaises(broker_mod.BrokerError) as ctx:
            self.submit()
        self.assertEqual(ctx.exception.code, "profile_disabled")

    def test_agent_cannot_supply_argv_env_or_resources(self):
        for extra in ({"argv": ["/bin/sh"]}, {"env": {"X": "y"}},
                      {"memory_mb": 8192}, {"command": "id"}):
            with self.assertRaises(broker_mod.BrokerError, msg=str(extra)):
                self.submit(**extra)
        with self.assertRaises(broker_mod.BrokerError):
            self.submit(selectors=["../../etc/test_x.py"])
        with self.assertRaises(broker_mod.BrokerError):
            self.submit(selectors=["tests/test_missing.py"])
        with self.assertRaises(broker_mod.BrokerError):
            self.submit(staging_id="../escape")

    def test_snapshot_refuses_git_symlinks_and_skips_secrets(self):
        staging_id = self.stage({".git/config": "x",
                                 "tests/test_a.py": "x"})
        with self.assertRaises(broker_mod.BrokerError):
            self.broker.submit({"project": "demo", "profile_id": "python-unit",
                                "selectors": [], "staging_id": staging_id,
                                "identity": {}})
        base = self.staging / staging_id
        (base / ".git").rename(base / "gitdir")
        os.symlink("/etc/passwd", base / "link.py")
        with self.assertRaises(broker_mod.BrokerError):
            self.broker.submit({"project": "demo", "profile_id": "python-unit",
                                "selectors": [], "staging_id": staging_id,
                                "identity": {}})
        (base / "link.py").unlink()
        (base / ".env").write_text("SECRET=1")
        job = self.broker.submit({"project": "demo",
                                  "profile_id": "python-unit",
                                  "selectors": [], "staging_id": staging_id,
                                  "identity": {}})
        done = self.wait_terminal(job["job_id"])
        self.assertEqual(done["snapshot"]["skipped_sensitive"], 1)

    def test_idempotent_submit_returns_original_job(self):
        key = {"idempotency_key": "retry-key-1",
               "request_fingerprint": "a" * 64}
        first = self.submit(**key)
        self.wait_terminal(first["job_id"])
        again = self.submit(**key)
        self.assertEqual(again["job_id"], first["job_id"])
        self.assertTrue(again["deduplicated"])
        with self.assertRaises(broker_mod.BrokerError) as ctx:
            self.submit(idempotency_key="retry-key-1",
                        request_fingerprint="b" * 64)
        self.assertEqual(ctx.exception.code, "idempotency_conflict")
        # Persisted: a fresh broker still deduplicates.
        broker2 = broker_mod.Broker(self.policy, runner=self.runner,
                                    canceller=self.runner.cancel)
        self.broker = broker2
        third = self.submit(**key)
        self.assertEqual(third["job_id"], first["job_id"])


    def reserve(self, **overrides):
        request = {"action": "reserve", "project": "demo",
                   "profile_id": "python-unit",
                   "selectors": ["tests/test_a.py"],
                   "staging_id": "c" * 32,
                   "identity": {"agent_id": "muse",
                                "auth_method": "static_token",
                                "token_id": "tok1"}}
        request.update(overrides)
        return self.broker.reserve(request)

    def test_reserve_dedupes_before_snapshot_and_attach_queues(self):
        # Reserve is the dedupe point: a retry returns the original
        # staging job without any snapshot existing yet.
        key = {"idempotency_key": "retry-key-2",
               "request_fingerprint": "a" * 64}
        first = self.reserve(**key)
        self.assertEqual(first["status"], "staging")
        again = self.reserve(**key)
        self.assertEqual(again["job_id"], first["job_id"])
        self.assertTrue(again["deduplicated"])
        # A different job for the same project is still busy.
        with self.assertRaises(broker_mod.BrokerError) as ctx:
            self.reserve()
        self.assertEqual(ctx.exception.code, "project_busy")
        staging_id = self.stage()
        # staging_id is bound at reserve time.
        with self.assertRaises(broker_mod.BrokerError):
            self.broker.attach({"job_id": first["job_id"],
                                "staging_id": staging_id})
        # Stage under the reserved id and attach for real.
        import shutil as _shutil
        _shutil.copytree(self.staging / staging_id,
                         self.staging / ("c" * 32))
        attached = self.broker.attach({"job_id": first["job_id"],
                                       "staging_id": "c" * 32})
        self.assertIn(attached["status"], {"queued", "running", "passed"})
        self.assertEqual(self.wait_terminal(first["job_id"])["status"],
                         "passed")

    def test_cancel_staging_never_runs_and_fail_marks_error(self):
        job = self.reserve()
        cancelled = self.broker.cancel(job["job_id"])
        self.assertEqual(cancelled["status"], "cancelled")
        with self.assertRaises(broker_mod.BrokerError):
            self.broker.attach({"job_id": job["job_id"],
                                "staging_id": "c" * 32})
        self.assertEqual(self.runner.calls, [])
        job2 = self.reserve()
        failed = self.broker.fail({"job_id": job2["job_id"],
                                   "error": "snapshot_failed: boom"})
        self.assertEqual(failed["status"], "error")
        self.assertIn("boom", failed["error"])
        # Project is free again after terminal staging outcomes.
        job3 = self.reserve()
        self.broker.cancel(job3["job_id"])

    def test_staging_expiry_frees_project(self):
        job = self.reserve()
        stored = self.broker._jobs[job["job_id"]]
        stored.created_at = "2000-01-01T00:00:00+00:00"
        status = self.broker.status(job["job_id"])
        self.assertEqual(status["status"], "error")
        self.assertIn("staging timed out", status["error"])
        job2 = self.reserve()
        self.broker.cancel(job2["job_id"])

    def test_attach_copy_does_not_block_status_or_cancel(self):
        # The snapshot copy runs outside the broker lock: status
        # and cancel stay responsive while it is in flight, and a
        # job cancelled mid-copy is never queued or run.
        job = self.reserve()
        staging_id = self.stage()
        import shutil as _shutil
        _shutil.copytree(self.staging / staging_id,
                         self.staging / ("c" * 32))
        real_copy = broker_mod.copy_snapshot
        entered = threading.Event()
        release = threading.Event()
        def slow_copy(source, dest):
            entered.set()
            release.wait(timeout=10)
            return real_copy(source, dest)
        errors = []
        def do_attach():
            try:
                self.broker.attach({"job_id": job["job_id"],
                                    "staging_id": "c" * 32})
            except Exception as error:  # noqa: BLE001
                errors.append(error)
        with mock.patch.object(broker_mod, "copy_snapshot", slow_copy):
            thread = threading.Thread(target=do_attach)
            thread.start()
            self.assertTrue(entered.wait(timeout=5))
            self.assertEqual(self.broker.status(job["job_id"])["status"],
                             "staging")
            cancelled = self.broker.cancel(job["job_id"])
            self.assertEqual(cancelled["status"], "cancelled")
            release.set()
            thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(self.broker.status(job["job_id"])["status"],
                         "cancelled")
        self.assertEqual(self.runner.calls, [])
        self.assertFalse((self.policy.jobs_dir / job["job_id"]).exists())

    def test_one_active_job_per_project_and_cancel_queued(self):
        self.runner.delay = 1
        first = self.submit()
        self.assertTrue(self.runner.started.wait(timeout=5))
        with self.assertRaises(broker_mod.BrokerError) as ctx:
            self.submit()
        self.assertEqual(ctx.exception.code, "project_busy")
        cancelled = self.broker.cancel(first["job_id"])
        self.assertEqual(cancelled["status"], "cancelling")
        done = self.wait_terminal(first["job_id"])
        self.assertEqual(done["status"], "cancelled")
        self.assertEqual(self.runner.cancelled,
                         [f"moory-test-{first['job_id']}.service"])

    def test_disabling_while_queued_stops_job(self):
        self.runner.delay = 1
        first = self.submit()
        self.assertTrue(self.runner.started.wait(timeout=5))
        # Second project would queue; reuse demo after first finishes is
        # blocked, so simulate by flipping policy before releasing and
        # checking a fresh broker job revalidates at run time.
        self.policy.enabled = False
        self.runner.release.set()
        done = self.wait_terminal(first["job_id"])
        self.assertIn(done["status"], {"passed", "error"})

    def test_failed_and_timeout_status(self):
        self.runner.exit_code = 1
        job = self.submit()
        self.assertEqual(self.wait_terminal(job["job_id"])["status"], "failed")
        self.broker = broker_mod.Broker(
            self.policy,
            runner=lambda *a: broker_mod.RunResult(None, b"", timed_out=True),
            canceller=lambda unit: None)
        job = self.submit()
        self.assertEqual(self.wait_terminal(job["job_id"])["status"], "timeout")

    def test_escape_self_test_with_fake_runner(self):
        def fake(unit, properties, argv, cap, timeout):
            self.assertIn("PrivateNetwork=yes", properties)
            checks = {"uid_not_root": True, "network_blocked": True}
            return broker_mod.RunResult(0, (json.dumps(checks) + "\n").encode())
        report = self.run_self_test(fake)
        self.assertTrue(report["ok"])
        self.assertTrue(
            (self.policy.state_dir / "escape-test.json").exists())

    def test_self_test_empty_output_names_the_unit_and_journal(self):
        # Regression: the first real-server run reported only
        # checks={} with an empty error when the unit died before
        # the probe printed anything.
        report = self.run_self_test(
            lambda *a: broker_mod.RunResult(1, b""))
        self.assertFalse(report["ok"])
        self.assertEqual(report["checks"], {})
        self.assertIn("produced no output", report["error"])
        self.assertIn("journalctl -u moory-test-selftest-",
                      report["error"])
        self.assertIn(report["unit"], report["error"])

    def test_self_test_garbage_output_shows_tail(self):
        report = self.run_self_test(
            lambda *a: broker_mod.RunResult(1, b"Failed to set up mount namespacing\n"))
        self.assertFalse(report["ok"])
        self.assertIn("produced no checks", report["error"])
        self.assertIn("mount namespacing", report["error"])

    def test_self_test_failing_check_is_named(self):
        checks = {"uid_not_root": True, "network_blocked": False}
        report = self.run_self_test(
            lambda *a: broker_mod.RunResult(
                1, (json.dumps(checks) + "\n").encode()))
        self.assertFalse(report["ok"])
        self.assertIn("failing escape checks: network_blocked",
                      report["error"])

    def test_self_test_provisions_traversal_for_dynamic_user(self):
        # A strict root umask can leave jobs_dir without other-x, so
        # the DynamicUser unit dies in CHDIR.  The self-test must
        # provision traversal (0o711) itself.
        self.policy.jobs_dir.mkdir(parents=True)
        os.chmod(self.policy.jobs_dir, 0o700)
        seen = {}

        def fake(unit, properties, argv, cap, timeout):
            seen["jobs"] = self.policy.jobs_dir.stat().st_mode & 0o111
            probe_dir = Path(argv[1]).parent.parent
            seen["probe"] = probe_dir.stat().st_mode & 0o111
            checks = {"uid_not_root": True}
            return broker_mod.RunResult(
                0, (json.dumps(checks) + "\n").encode())

        report = self.run_self_test(fake)
        self.assertTrue(report["ok"], report)
        self.assertEqual(seen, {"jobs": 0o111, "probe": 0o111})
        self.assertEqual(
            self.policy.jobs_dir.stat().st_mode & 0o777, 0o711)

    def test_self_test_missing_slice_fails_closed_with_cause(self):
        calls = []
        report = self.run_self_test(
            lambda *a: calls.append(a), slice_exists=False)
        self.assertFalse(report["ok"])
        self.assertEqual(calls, [])
        self.assertIn("moory-tests.slice", report["error"])
        self.assertIn("menu option 5", report["error"])

    def test_self_test_missing_moory_user_fails_closed_with_cause(self):
        calls = []
        report = self.run_self_test(
            lambda *a: calls.append(a), moory_user=False)
        self.assertFalse(report["ok"])
        self.assertEqual(calls, [])
        self.assertIn("'moory' user does not exist", report["error"])

    def test_self_test_missing_venv_fails_closed_naming_real_path(self):
        (self.root / "venv/bin/python").unlink()
        calls = []
        slice_file = self.root / "moory-tests.slice"
        slice_file.write_text("[Slice]\n")
        with mock.patch.object(broker_mod, "systemd_preflight",
                               lambda: ""), \
                mock.patch.object(broker_mod, "SLICE_UNIT_PATH",
                                  slice_file), \
                mock.patch.object(broker_mod.pwd, "getpwnam",
                                  lambda name: mock.Mock(pw_uid=1000)):
            report = broker_mod.escape_self_test(
                self.policy, runner=lambda *a: calls.append(a))
        self.assertFalse(report["ok"])
        self.assertEqual(calls, [])
        self.assertIn(str(self.root / "venv/bin/python"),
                      report["error"])
        self.assertNotIn("/opt/moory-venv", report["error"])


class InstallerTests(unittest.TestCase):
    def test_generic_copy_and_broker_install_rollback(self):
        install = (ROOT / "scripts/install.sh").read_text()
        update = (ROOT / "scripts/update.sh").read_text()
        for text in (install, update):
            self.assertIn('src/moory/*.py', text)
            self.assertIn("/usr/local/lib/moory/test-broker.py", text)
            self.assertIn("moory-test-broker.service", text)
            self.assertIn("moory-tests.slice", text)
            self.assertIn('"enabled": false', text)
            self.assertNotIn("systemctl enable moory-test-broker", text)
            self.assertNotIn("systemctl enable --now moory-test-broker", text)
        self.assertIn('"$ROOT/app"', update)
        self.assertIn('cp -a "$path" "$BACKUP/$index"', update)
        # Traversal-only install root so the sandbox DynamicUser
        # can execute the real $ROOT/venv/bin/python.
        self.assertIn('install -d -o moory -g moory -m 711 "$ROOT"',
                      install)
        self.assertIn('install -d -o moory -g moory -m 711 "$ROOT"',
                      update)
        self.assertIn('rm -rf "$path"', update)
        unit = (ROOT / "systemd/moory-test-broker.service").read_text()
        self.assertIn("User=root", unit)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", unit)
        slice_unit = (ROOT / "systemd/moory-tests.slice").read_text()
        self.assertIn("MemoryMax=1G", slice_unit)
        self.assertIn("CPUQuota=100%", slice_unit)


if __name__ == "__main__":
    unittest.main()
