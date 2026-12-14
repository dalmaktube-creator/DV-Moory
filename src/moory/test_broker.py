"""Root-owned test-execution broker (phase 2b, PR-2B2).  Disabled by default.

Moory (user ``moory``) must never be able to create arbitrary transient
systemd units -- that permission is effectively root.  Instead this
small broker, installed root-owned under ``/usr/local/lib/moory`` and
run as root by ``moory-test-broker.service``, accepts only
``{project, profile_id, selectors, staging_id, identity}`` over a Unix
socket from the ``moory`` user.  It re-reads the operator registry and
policy itself, re-validates the profile with the same schema as the
server, copies the staged snapshot (no ``.git``, no symlinks, no
sensitive files) into a root-owned job directory, and runs the fixed
profile argv as a transient systemd service with DynamicUser, no
network, secrets made inaccessible, and hard resource caps.

Fail-closed everywhere: policy disabled, profile missing/disabled,
systemd/cgroup unavailable, snapshot invalid, or queue full all mean
"do not run".  There is no unsandboxed fallback path in this file.

CPU/RAM come from the operator's menu allocation in
``test-resources.json`` beside the policy (default 1 core / 1024 MB,
minimum 0.25 core / 256 MB); the unit gets the lowest of profile,
allocation and detected server capacity.

The service is installed but NOT enabled by install/update; enabling
is an explicit operator step after ``--self-test`` escape checks pass
on the real server (PR-2B4).
"""
from __future__ import annotations

import argparse
import grp
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

try:
    from test_profiles import (DEFAULT_CPU_PERCENT, DEFAULT_MEMORY_MB,
                               MAX_CONCURRENT_JOBS, MAX_CPU_PERCENT,
                               MAX_MEMORY_MB, MAX_QUEUED_JOBS,
                               MIN_CPU_PERCENT, MIN_MEMORY_MB, ProfileError,
                               effective_resources, expand_argv,
                               python_unit_profile, validate_selectors,
                               validate_test_profiles)
except ImportError:  # package import (tests, tooling)
    from moory.test_profiles import (DEFAULT_CPU_PERCENT,
                                     DEFAULT_MEMORY_MB, MAX_CONCURRENT_JOBS,
                                     MAX_CPU_PERCENT, MAX_MEMORY_MB,
                                     MAX_QUEUED_JOBS, MIN_CPU_PERCENT,
                                     MIN_MEMORY_MB, ProfileError,
                                     effective_resources, expand_argv,
                                     python_unit_profile, validate_selectors,
                                     validate_test_profiles)

JOB_ID_RE = re.compile(r"[a-f0-9]{32}\Z")
PROJECT_RE = re.compile(r"[a-z][a-z0-9_-]{1,31}\Z")
MAX_SNAPSHOT_FILES = 20_000
MAX_SNAPSHOT_BYTES = 256 * 1024 * 1024
MAX_SNAPSHOT_FILE_BYTES = 32 * 1024 * 1024
MAX_REQUEST_BYTES = 65_536
JOB_RETENTION_SECONDS = 7 * 86400
SENSITIVE_NAMES = {".env", ".ssh", ".npmrc", ".pypirc", ".netrc",
                   ".git-credentials", "auth.json", "credentials",
                   "credentials.json", "id_rsa", "id_ed25519", "secrets",
                   "service-account.json", "wallet.dat"}
SENSITIVE_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".jks", ".keystore",
                      ".db", ".sqlite", ".sqlite3", ".bak", ".backup",
                      ".dump", ".token")
TERMINAL = {"passed", "failed", "cancelled", "timeout", "error"}
ACTIVE = {"staging", "queued", "running", "cancelling"}
# A reserved job whose snapshot never attaches (caller died)
# fails after this long instead of blocking its project.
STAGING_TIMEOUT_SECONDS = 600
SLICE_UNIT_PATH = Path("/etc/systemd/system/moory-tests.slice")


class BrokerError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Policy:
    enabled: bool = False
    root: Path = Path("/srv/moory")
    registry_path: Path | None = None
    staging_dir: Path | None = None
    jobs_dir: Path = Path("/var/lib/moory-test-jobs")
    state_dir: Path = Path("/var/lib/moory-test-broker")
    socket_path: Path = Path("/run/moory-test-broker/broker.sock")
    venv_path: Path | None = None
    allowed_uid: int | None = None  # moory uid; None = resolve by name
    max_concurrent: int = MAX_CONCURRENT_JOBS
    max_queued: int = MAX_QUEUED_JOBS
    # Operator menu allocation; loaded from test-resources.json beside
    # the policy file, never from the agent or the repository.
    cpu_percent: int = DEFAULT_CPU_PERCENT
    memory_mb: int = DEFAULT_MEMORY_MB

    def __post_init__(self):
        if self.registry_path is None:
            self.registry_path = self.root / "config/projects.json"
        if self.staging_dir is None:
            self.staging_dir = self.root / "state/test-staging"
        if self.venv_path is None:
            self.venv_path = self.root / "venv"
        if not 1 <= self.max_concurrent <= MAX_CONCURRENT_JOBS:
            raise BrokerError("invalid_policy",
                              "max_concurrent exceeds the hard server cap")
        if not 0 <= self.max_queued <= MAX_QUEUED_JOBS:
            raise BrokerError("invalid_policy",
                              "max_queued exceeds the hard server cap")
        if not MIN_CPU_PERCENT <= self.cpu_percent <= MAX_CPU_PERCENT:
            raise BrokerError("invalid_policy",
                              "cpu allocation outside the allowed range")
        if not MIN_MEMORY_MB <= self.memory_mb <= MAX_MEMORY_MB:
            raise BrokerError("invalid_policy",
                              "memory allocation outside the allowed range")


_POLICY_KEYS = {"enabled", "root", "registry_path", "staging_dir", "jobs_dir",
                "state_dir", "socket_path", "venv_path", "max_concurrent",
                "max_queued"}


def load_policy(path: Path) -> Policy:
    """Load the root-owned policy; missing/invalid means disabled."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return Policy(enabled=False)
    if not isinstance(raw, dict) or set(raw) - _POLICY_KEYS:
        return Policy(enabled=False)
    kwargs: dict[str, Any] = {"enabled": raw.get("enabled") is True}
    for key in ("root", "registry_path", "staging_dir", "jobs_dir",
                "state_dir", "socket_path", "venv_path"):
        if key in raw:
            value = raw[key]
            if not isinstance(value, str) or not value.startswith("/") \
                    or ".." in Path(value).parts:
                return Policy(enabled=False)
            kwargs[key] = Path(value)
    for key in ("max_concurrent", "max_queued"):
        if key in raw:
            if not isinstance(raw[key], int) or isinstance(raw[key], bool):
                return Policy(enabled=False)
            kwargs[key] = raw[key]
    resources_path = Path(path).with_name("test-resources.json")
    if resources_path.exists():
        try:
            resources = json.loads(
                resources_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return Policy(enabled=False)
        if not isinstance(resources, dict) \
                or set(resources) != {"cpu_percent", "memory_mb"} \
                or any(not isinstance(resources[key], int)
                       or isinstance(resources[key], bool)
                       for key in resources):
            return Policy(enabled=False)
        kwargs["cpu_percent"] = resources["cpu_percent"]
        kwargs["memory_mb"] = resources["memory_mb"]
    try:
        return Policy(**kwargs)
    except BrokerError:
        return Policy(enabled=False)


def load_registry_profile(policy: Policy, project: str,
                          profile_id: str) -> dict[str, Any]:
    """Re-read the operator registry; never trust the caller's copy."""
    if not PROJECT_RE.fullmatch(project or ""):
        raise BrokerError("invalid_project", "invalid project name")
    try:
        raw = json.loads(Path(policy.registry_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise BrokerError("registry_unavailable",
                          "project registry cannot be read") from error
    config = raw.get(project) if isinstance(raw, dict) else None
    if not isinstance(config, dict):
        raise BrokerError("unknown_project", f"unknown project {project}")
    try:
        profiles = validate_test_profiles(config.get("test_profiles"))
    except ProfileError as error:
        raise BrokerError("invalid_profile", str(error)) from error
    profile = profiles.get(profile_id)
    if profile is None:
        raise BrokerError("unknown_profile",
                          f"project {project} has no test profile {profile_id}")
    if not profile["enabled"]:
        raise BrokerError("profile_disabled",
                          f"test profile {profile_id} is disabled")
    return profile


# --- sandbox unit -----------------------------------------------------------

def venv_python_path(policy: Policy) -> Path:
    """Interpreter of the real install: <root>/venv/bin/python.

    ``policy.root``/``policy.venv_path`` come from the root-owned
    policy file written by the installer (e.g. /srv/moory), never
    from the agent.  The sandbox must execute exactly this path:
    an invented bind destination (/opt/moory-venv) does not exist
    on the real server, so systemd reported "Failed to find
    executable /opt/moory-venv/bin/python" and the escape self-test
    could never pass.
    """
    return Path(policy.venv_path) / "bin/python"


def profile_venv_path(policy: Policy,
                      profile: dict[str, Any]) -> Path | None:
    """Operator venv for a profile, or None for Moory's own venv.

    The profile carries only an identifier; resolution is fixed to
    ``<root>/test-venvs/<id>`` so neither agent nor repository can
    point the sandbox at an arbitrary interpreter tree.
    """
    venv_id = str(profile.get("venv") or "")
    if not venv_id:
        return None
    return Path(policy.root) / "test-venvs" / venv_id


def _venv_sandbox_readable(venv: Path) -> bool:
    """Sentinel check: can the DynamicUser read the venv at all?

    A venv built by the root installer under a strict umask
    (027/077) lands 640/750 root-owned throughout, so the sandbox
    cannot read ``pyvenv.cfg`` or site-packages and every import of
    an installed package fails.  The sentinels are the first things
    the interpreter touches; when they lack other-read/traverse the
    whole tree was built that way.
    """
    cfg = venv / "pyvenv.cfg"
    if cfg.is_file() and not cfg.stat().st_mode & 0o004:
        return False
    lib = venv / "lib"
    if lib.is_dir() and lib.stat().st_mode & 0o005 != 0o005:
        return False
    return True


def _provision_venv_readable(venv: Path) -> None:
    """Add other read/traverse to the venv tree (``chmod -R a+rX``).

    The venv holds only public packages, never secrets, and the
    sandbox bind is read-only; write bits are never added.  Symlinks
    are not followed, so a link out of the venv (bin/python ->
    /usr/bin) never chmods its target.
    """
    for dirpath, dirnames, filenames in os.walk(venv):
        directory = Path(dirpath)
        if not directory.is_symlink():
            os.chmod(directory, directory.stat().st_mode | 0o005)
        for name in filenames:
            path = directory / name
            if path.is_symlink():
                continue
            mode = path.stat().st_mode
            os.chmod(path, mode | 0o004
                     | (0o001 if mode & 0o111 else 0))


def venv_preflight(policy: Policy, *, provision: bool = False,
                   venv: Path | None = None) -> str:
    """Return '' when the real venv python can run in the sandbox.

    Checks the actual install path (not an assumed one) and that
    the DynamicUser can traverse to it: the install root is mode
    750, which blocks traversal to <root>/venv/bin/python.  With
    ``provision`` (root callers: broker, self-test) traversal-only
    0o711 is applied to the root/venv/bin directories, like the
    jobs/probe directories; contents keep their own modes and
    secrets stay in 750/700 subdirectories.
    """
    venv = Path(venv) if venv is not None else Path(policy.venv_path)
    python = venv / "bin/python"
    if not python.exists():
        if venv == Path(policy.venv_path):
            return (f"venv python {python} does not exist; repair the "
                    "install with the Moory update (menu option 5), "
                    "then retry")
        return (f"operator test venv {venv} is not provisioned "
                f"({python} missing); create it on the server first, "
                "then retry")
    if venv.is_symlink() or not (venv / "pyvenv.cfg").is_file():
        return f"{venv} is not a real Python venv; refusing to bind it"
    if not os.access(python, os.X_OK):
        return (f"{python} exists but is not executable; repair it "
                "with the Moory update (menu option 5), then retry")
    chain = [Path(policy.root)]
    if venv.parent != Path(policy.root):
        chain.append(venv.parent)
    chain += [venv, venv / "bin"]
    for directory in chain:
        try:
            mode = directory.stat().st_mode
        except OSError as error:
            return f"cannot stat {directory} for sandbox traversal: {error}"
        if mode & 0o001:
            continue
        if not provision or directory.is_symlink():
            return (f"{directory} is not traversable by the sandbox "
                    f"user, so {python} cannot be executed; run the "
                    "Moory update (menu option 5), then retry")
        try:
            os.chmod(directory, 0o711)
        except OSError as error:
            return (f"cannot provision traversal on {directory} "
                    f"for the sandbox: {error}")
    if not _venv_sandbox_readable(venv):
        if not provision:
            return (f"venv {venv} is not readable by the sandbox "
                    "user, so installed packages cannot be imported; "
                    "run the Moory update (menu option 5), then retry")
        try:
            _provision_venv_readable(venv)
        except OSError as error:
            return (f"cannot provision sandbox readability on "
                    f"{venv}: {error}")
    return ""


def sandbox_properties(policy: Policy, profile: dict[str, Any],
                       snapshot: Path,
                       capacity: dict[str, int] | None = None,
                       ) -> tuple[list[str], str]:
    """Exact transient-unit properties; also returns the interpreter.

    Pure function so tests can pin every isolation property.  The
    snapshot is read-only, /tmp and /var/tmp are size-capped tmpfs,
    secrets and the broker socket are inaccessible, and the network
    namespace has loopback only.
    """
    root = policy.root
    venv = profile_venv_path(policy, profile) or Path(policy.venv_path)
    venv_python = venv / "bin/python"
    use_venv = os.access(venv_python, os.X_OK) and \
        (venv / "pyvenv.cfg").is_file() and not venv.is_symlink()
    # Execute the real install path and bind the venv read-only at
    # that same path; never invent a destination that may not exist.
    # A profile that names an operator venv never falls back to a
    # different interpreter: missing venv means the job fails closed
    # (preflight names the fix), not silently wrong dependencies.
    python = str(venv_python) if use_venv or profile.get("venv") \
        else "/usr/bin/python3"
    pythonpath = [str(snapshot)] + [
        str(snapshot / entry) for entry in profile.get("pythonpath", [])
        if entry != "."]
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "LANG": "C.UTF-8",
        "PYTHONPATH": ":".join(dict.fromkeys(pythonpath)),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        **{k: v for k, v in profile.get("env", {}).items()},
        # Never let sandboxed code resolve the live install root:
        # importing moory.server must see an empty registry, not
        # stat /srv/moory/config/projects.json (inaccessible here,
        # which raised PermissionError at import time).
        "MOORY_ROOT": "/tmp/moory-sandbox-root",
    }
    # Lowest of profile, operator allocation and server capacity: a
    # transferred allocation larger than this server is clamped here.
    effective = effective_resources(
        profile,
        {"cpu_percent": policy.cpu_percent, "memory_mb": policy.memory_mb},
        capacity)
    memory_mb = effective["memory_mb"]
    props = [
        "Slice=moory-tests.slice",
        "DynamicUser=yes",
        "PrivateUsers=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "RestrictRealtime=yes",
        "RemoveIPC=yes",
        "KeyringMode=private",
        "UMask=0077",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateDevices=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "ProtectProc=invisible",
        "ProcSubset=pid",
        "PrivateNetwork=yes",
        "IPAddressDeny=any",
        "IPAddressAllow=localhost",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "RestrictNamespaces=yes",
        "SystemCallArchitectures=native",
        "SystemCallFilter=@system-service",
        "SystemCallErrorNumber=EPERM",
        "MemoryDenyWriteExecute=yes",
        f"MemoryMax={memory_mb}M",
        f"MemoryHigh={max(1, memory_mb * 9 // 10)}M",
        "MemorySwapMax=0",
        f"CPUQuota={effective['cpu_percent']}%",
        "CPUWeight=10",
        "IOWeight=10",
        "Nice=10",
        f"TasksMax={int(profile['tasks_max'])}",
        f"RuntimeMaxSec={int(profile['timeout_seconds'])}",
        "TimeoutStopSec=5",
        "KillMode=control-group",
        "LimitFSIZE=67108864",
        "LimitNOFILE=1024",
        "LimitCORE=0",
        f"WorkingDirectory={snapshot}",
        f"ReadOnlyPaths={snapshot}",
        "TemporaryFileSystem=/tmp:rw,size=268435456,mode=1777",
        "TemporaryFileSystem=/var/tmp:rw,size=67108864,mode=1777",
        # Secrets, live clones, state and IPC endpoints are invisible,
        # not merely read-only (read-only would not stop AF_UNIX).
        "InaccessiblePaths=" + " ".join([
            f"-{root}/config", f"-{root}/.ssh", f"-{root}/state",
            f"-{root}/repos", f"-{root}/logs", f"-{root}/app",
            "-/etc/moory", "-/run/moory-test-broker",
            "-/run/docker.sock", "-/run/dbus", "-/run/user",
        ]),
    ]
    if use_venv:
        props.append(f"BindReadOnlyPaths={venv}:{venv}")
    props.extend(f"Environment={key}={value}" for key, value in env.items())
    return props, python


def systemd_preflight() -> str:
    """Return '' when the sandbox can run, else why it must not."""
    if not Path("/run/systemd/system").is_dir():
        return "systemd is not the running init system"
    for binary in ("/usr/bin/systemd-run", "/usr/bin/systemctl"):
        if not os.access(binary, os.X_OK):
            return f"{binary} is unavailable"
    if not Path("/sys/fs/cgroup/cgroup.controllers").exists():
        return "cgroup v2 is unavailable"
    return ""


@dataclass
class RunResult:
    exit_code: int | None
    output: bytes
    timed_out: bool = False
    error: str = ""


Runner = Callable[[str, list[str], list[str], int, int], RunResult]
Canceller = Callable[[str], None]


def systemd_runner(unit: str, properties: list[str], argv: list[str],
                   output_cap: int, timeout_seconds: int) -> RunResult:
    """Run one transient unit; output is capped while streaming."""
    problem = systemd_preflight()
    if problem:
        return RunResult(None, b"", error=f"sandbox unavailable: {problem}")
    command = ["/usr/bin/systemd-run", f"--unit={unit}", "--collect",
               "--wait", "--pipe", "--quiet"]
    command += [f"--property={prop}" for prop in properties]
    command += ["--", *argv]
    try:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT)
    except OSError as error:
        return RunResult(None, b"", error=f"systemd-run failed: {error}")
    chunks: list[bytes] = []
    total = 0
    overflow = threading.Event()

    def reader():
        nonlocal total
        assert proc.stdout is not None
        while True:
            chunk = proc.stdout.read(65536)
            if not chunk:
                return
            total += len(chunk)
            if total <= output_cap:
                chunks.append(chunk)
            elif not overflow.is_set():
                overflow.set()
                subprocess.run(["/usr/bin/systemctl", "stop", unit],
                               capture_output=True, timeout=15)

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    timed_out = False
    try:
        exit_code = proc.wait(timeout=timeout_seconds + 20)
    except subprocess.TimeoutExpired:
        timed_out = True
        subprocess.run(["/usr/bin/systemctl", "stop", unit],
                       capture_output=True, timeout=15)
        try:
            exit_code = proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            exit_code = proc.wait()
    thread.join(timeout=5)
    output = b"".join(chunks)[:output_cap]
    if overflow.is_set():
        output += b"\n[output cap exceeded; job stopped]\n"
    return RunResult(exit_code, output, timed_out=timed_out)


def systemd_cancel(unit: str) -> None:
    subprocess.run(["/usr/bin/systemctl", "stop", unit],
                   capture_output=True, timeout=20)


# --- snapshot ---------------------------------------------------------------

def _is_sensitive(relative: Path) -> bool:
    return any(part in SENSITIVE_NAMES or part.startswith(".env")
               for part in relative.parts) or \
        relative.name.lower().endswith(SENSITIVE_SUFFIXES)


def _copy_file_fast(source: Path, target: Path, size: int) -> None:
    """Kernel-side copy (copy_file_range/reflink) with a plain fallback."""
    with open(source, "rb") as src, \
            os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT
                              | os.O_EXCL, 0o444), "wb") as dst:
        if size and hasattr(os, "copy_file_range"):
            remaining = size
            try:
                while remaining > 0:
                    moved = os.copy_file_range(
                        src.fileno(), dst.fileno(), remaining)
                    if moved <= 0:
                        raise OSError("copy_file_range made no progress")
                    remaining -= moved
                return
            except OSError:
                src.seek(0)
                dst.seek(0)
                dst.truncate()
        shutil.copyfileobj(src, dst, 1024 * 1024)


def copy_snapshot(source: Path, dest: Path) -> dict[str, int]:
    """Copy a staged snapshot root-side, refusing anything unsafe."""
    if source.is_symlink() or not source.is_dir():
        raise BrokerError("invalid_snapshot", "staged snapshot is missing")
    dest.mkdir(parents=True, mode=0o711)
    copied_dirs: list[Path] = []
    files = 0
    total = 0
    skipped = 0
    stack = [(source, dest, Path("."))]
    while stack:
        src_dir, dst_dir, rel_dir = stack.pop()
        for entry in sorted(os.scandir(src_dir), key=lambda e: e.name):
            relative = rel_dir / entry.name
            if entry.name == ".git":
                raise BrokerError("invalid_snapshot",
                                  "snapshot must not contain .git")
            if entry.is_symlink():
                raise BrokerError("invalid_snapshot",
                                  f"snapshot contains a symlink: {relative}")
            if entry.is_dir(follow_symlinks=False):
                if _is_sensitive(relative):
                    skipped += 1
                    continue
                target = dst_dir / entry.name
                # Writable while copying; sealed read-only below, once
                # every file is in place (root or not, order matters).
                target.mkdir(mode=0o755)
                copied_dirs.append(target)
                stack.append((Path(entry.path), target, relative))
                continue
            if not entry.is_file(follow_symlinks=False):
                raise BrokerError("invalid_snapshot",
                                  f"snapshot contains a special file: {relative}")
            if _is_sensitive(relative):
                skipped += 1
                continue
            info = entry.stat(follow_symlinks=False)
            if info.st_nlink > 1:
                raise BrokerError("invalid_snapshot",
                                  f"snapshot contains a hard link: {relative}")
            if info.st_size > MAX_SNAPSHOT_FILE_BYTES:
                raise BrokerError("snapshot_too_large",
                                  f"snapshot file too large: {relative}")
            files += 1
            total += info.st_size
            if files > MAX_SNAPSHOT_FILES or total > MAX_SNAPSHOT_BYTES:
                raise BrokerError("snapshot_too_large", "snapshot exceeds caps")
            target = dst_dir / entry.name
            _copy_file_fast(Path(entry.path), target, info.st_size)
            # Explicit mode, never the creation mode: the broker
            # unit runs with UMask=0077, which masks 0o444 down to
            # 0o400 root-only, so the sandbox DynamicUser could not
            # read the snapshot at all (PermissionError on the first
            # test file).  The self-test probe chmodded its file
            # explicitly, which is why activation passed while real
            # jobs failed.  Read-only for everyone; execute only
            # when the source was executable.
            target.chmod(0o555 if info.st_mode & 0o111 else 0o444)
    for directory in sorted(copied_dirs, key=lambda p: len(p.parts),
                            reverse=True):
        directory.chmod(0o555)
    dest.chmod(0o555)
    return {"files": files, "bytes": total, "skipped_sensitive": skipped}


def _rmtree_force(path: Path) -> None:
    """Remove a read-only snapshot tree (chmod back on the way down)."""
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or not path.is_dir():
        path.parent.chmod(0o755)
        path.unlink(missing_ok=True)
        return
    path.chmod(0o755)
    for entry in os.scandir(path):
        _rmtree_force(Path(entry.path))
    path.rmdir()


# --- broker core --------------------------------------------------------------

@dataclass
class Job:
    job_id: str
    project: str
    profile_id: str
    selectors: list[str]
    identity: dict[str, str]
    status: str = "queued"
    created_at: str = field(default_factory=_now)
    started_at: str = ""
    finished_at: str = ""
    exit_code: int | None = None
    error: str = ""
    snapshot: dict[str, int] = field(default_factory=dict)
    cancel_requested: bool = False
    idempotency_key: str = ""
    request_fingerprint: str = ""
    staging_id: str = ""
    attaching: bool = False

    def public(self, output: str = "") -> dict[str, Any]:
        return {
            "job_id": self.job_id, "project": self.project,
            "profile_id": self.profile_id, "selectors": list(self.selectors),
            "status": self.status, "created_at": self.created_at,
            "started_at": self.started_at, "finished_at": self.finished_at,
            "exit_code": self.exit_code, "error": self.error,
            "snapshot": dict(self.snapshot),
            "idempotency_key": self.idempotency_key,
            "request_fingerprint": self.request_fingerprint,
            "identity": dict(self.identity), "output": output,
        }


class Broker:
    def __init__(self, policy: Policy, runner: Runner = systemd_runner,
                 canceller: Canceller = systemd_cancel):
        self.policy = policy
        self.runner = runner
        self.canceller = canceller
        self._jobs: dict[str, Job] = {}
        self._queue: list[str] = []
        self._condition = threading.Condition()
        self._worker: threading.Thread | None = None
        self._load_jobs()

    # persistence (root-owned state dir; output beside the record)
    def _job_path(self, job_id: str) -> Path:
        return self.policy.state_dir / "jobs" / f"{job_id}.json"

    def _output_path(self, job_id: str) -> Path:
        return self.policy.state_dir / "jobs" / f"{job_id}.output"

    def _save(self, job: Job) -> None:
        path = self._job_path(job.job_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(job.public()), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    def _load_jobs(self) -> None:
        directory = self.policy.state_dir / "jobs"
        try:
            entries = list(directory.glob("*.json"))
        except OSError:
            return
        for entry in entries[:500]:
            try:
                raw = json.loads(entry.read_text(encoding="utf-8"))
                job = Job(job_id=raw["job_id"], project=raw["project"],
                          profile_id=raw["profile_id"],
                          selectors=raw.get("selectors", []),
                          identity=raw.get("identity", {}),
                          status=raw.get("status", "error"),
                          created_at=raw.get("created_at", ""),
                          started_at=raw.get("started_at", ""),
                          finished_at=raw.get("finished_at", ""),
                          exit_code=raw.get("exit_code"),
                          error=raw.get("error", ""),
                          snapshot=raw.get("snapshot", {}),
                          idempotency_key=raw.get("idempotency_key", ""),
                          request_fingerprint=raw.get("request_fingerprint", ""))
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if job.status not in TERMINAL:
                # A broker restart orphans queued/running work; the unit
                # itself is collected by systemd, the job is an error.
                job.status = "error"
                job.error = "broker restarted before the job finished"
                job.finished_at = _now()
            self._jobs[job.job_id] = job

    def _audit(self, job: Job, event: str) -> None:
        record = {"time": _now(), "event": event, "job_id": job.job_id,
                  "project": job.project, "profile_id": job.profile_id,
                  "status": job.status, "exit_code": job.exit_code,
                  **{k: job.identity.get(k, "") for k in
                     ("agent_id", "auth_method", "token_id", "client_id")}}
        try:
            self.policy.state_dir.mkdir(parents=True, exist_ok=True)
            with open(self.policy.state_dir / "audit.jsonl", "a",
                      encoding="utf-8") as handle:
                handle.write(json.dumps(record) + "\n")
        except OSError:
            pass

    def _prune(self) -> None:
        cutoff = time.time() - JOB_RETENTION_SECONDS
        for job_id, job in list(self._jobs.items()):
            if job.status in TERMINAL:
                try:
                    if self._job_path(job_id).stat().st_mtime < cutoff:
                        self._job_path(job_id).unlink(missing_ok=True)
                        self._output_path(job_id).unlink(missing_ok=True)
                        del self._jobs[job_id]
                except OSError:
                    pass

    # API
    # Submit is split into reserve + attach (2026-12-14): staging and
    # copying a whole snapshot inside the request made run_tests
    # exceed the 30s proxy limit on a contended 25%-CPU-quota
    # server, so the caller never learned the job_id and retries
    # re-staged everything before the broker could deduplicate.
    # Reserve is the dedupe point and returns immediately with a
    # "staging" job; the snapshot copy happens in attach, outside
    # the broker lock, and only then does the job queue.  The
    # sandbox, caps and profile re-validation are unchanged.
    def _expire_staging(self) -> None:
        """Fail staging jobs whose snapshot never arrived.

        Caller holds the condition lock.  Without this a caller
        that died after reserve would block its project forever.
        """
        now = datetime.now(timezone.utc)
        for job in self._jobs.values():
            if job.status != "staging" or job.attaching:
                continue
            try:
                created = datetime.fromisoformat(job.created_at)
            except ValueError:
                continue
            if (now - created).total_seconds() > STAGING_TIMEOUT_SECONDS:
                job.status = "error"
                job.error = "snapshot staging timed out; resubmit"
                job.finished_at = _now()
                self._cleanup_snapshot(job)
                self._save(job)
                self._audit(job, "staging_timeout")

    def reserve(self, request: dict[str, Any]) -> dict[str, Any]:
        if not self.policy.enabled:
            raise BrokerError("execution_disabled",
                              "test execution is disabled by operator policy")
        allowed = {"action", "project", "profile_id", "selectors",
                   "staging_id", "identity", "idempotency_key",
                   "request_fingerprint"}
        if set(request) - allowed:
            raise BrokerError("invalid_request",
                              "unexpected fields; argv/env/resources are "
                              "operator-defined and never accepted")
        project = str(request.get("project", ""))
        profile_id = str(request.get("profile_id", ""))
        staging_id = str(request.get("staging_id", ""))
        if not JOB_ID_RE.fullmatch(staging_id):
            raise BrokerError("invalid_request", "invalid staging_id")
        try:
            selectors = validate_selectors(request.get("selectors", []))
        except ProfileError as error:
            raise BrokerError("invalid_selector", str(error)) from error
        load_registry_profile(self.policy, project, profile_id)
        identity_raw = request.get("identity") or {}
        identity = {key: str(identity_raw.get(key, ""))[:120] for key in
                    ("agent_id", "auth_method", "token_id", "client_id")}
        # Idempotency (Stripe-style): same agent + key + fingerprint
        # returns the original job instead of creating a duplicate;
        # same key with different parameters is a conflict.  This
        # check now runs before any snapshot work.
        idempotency_key = str(request.get("idempotency_key", "") or "")
        request_fingerprint = str(request.get("request_fingerprint", "") or "")
        if idempotency_key and not re.fullmatch(
                r"[A-Za-z0-9._-]{8,128}", idempotency_key):
            raise BrokerError("invalid_request", "invalid idempotency_key")
        if idempotency_key and not re.fullmatch(
                r"[a-f0-9]{64}", request_fingerprint):
            raise BrokerError(
                "invalid_request",
                "idempotency_key needs a request fingerprint")
        with self._condition:
            self._prune()
            self._expire_staging()
            if idempotency_key:
                for existing in self._jobs.values():
                    if (existing.idempotency_key == idempotency_key
                            and existing.identity.get("agent_id")
                            == identity.get("agent_id")):
                        if existing.request_fingerprint != request_fingerprint:
                            raise BrokerError(
                                "idempotency_conflict",
                                "idempotency_key was already used with "
                                "different parameters; use a new key")
                        return {**existing.public(), "deduplicated": True}
            active = [j for j in self._jobs.values()
                      if j.status in ACTIVE]
            if any(j.project == project for j in active):
                raise BrokerError("project_busy",
                                  f"a test job for {project} is already active")
            waiting = [j for j in active
                       if j.status in {"staging", "queued"}]
            if len(waiting) >= self.policy.max_queued:
                raise BrokerError("queue_full", "test job queue is full")
            job_id = secrets.token_hex(16)
            job_dir = self.policy.jobs_dir / job_id
            job_dir.mkdir(parents=True, mode=0o711)
            # mkdir's mode is masked by umask: under a strict root
            # umask (027) the job dir landed 0o700 and the sandbox
            # DynamicUser died in CHDIR (systemd exit 200, no output)
            # before any test ran.  The self-test already chmods its
            # probe dirs; real jobs must do the same for both parents.
            # 0o711 is traversal only: no listing.
            os.chmod(self.policy.jobs_dir, 0o711)
            os.chmod(job_dir, 0o711)
            job = Job(job_id=job_id, project=project, profile_id=profile_id,
                      selectors=selectors, identity=identity,
                      status="staging", staging_id=staging_id,
                      idempotency_key=idempotency_key,
                      request_fingerprint=request_fingerprint)
            self._jobs[job_id] = job
            self._save(job)
            self._audit(job, "reserved")
            return job.public()

    def attach(self, request: dict[str, Any]) -> dict[str, Any]:
        """Copy the staged snapshot into a reserved job and queue it.

        The copy runs outside the broker lock so status, cancel and
        idempotent retries stay responsive while it happens.
        """
        if set(request) - {"action", "job_id", "staging_id"}:
            raise BrokerError("invalid_request", "unexpected fields")
        job_id = str(request.get("job_id", ""))
        staging_id = str(request.get("staging_id", ""))
        if not JOB_ID_RE.fullmatch(job_id) \
                or not JOB_ID_RE.fullmatch(staging_id):
            raise BrokerError("invalid_request", "invalid job/staging id")
        with self._condition:
            self._expire_staging()
            job = self._jobs.get(job_id)
            if job is None:
                raise BrokerError("unknown_job", "unknown test job")
            if job.status != "staging" or job.attaching:
                raise BrokerError(
                    "invalid_state",
                    f"job is {job.status}, not awaiting a snapshot")
            if job.staging_id != staging_id:
                raise BrokerError("invalid_request",
                                  "staging_id does not match the reservation")
            # Re-validate at attach: disabling a profile or the
            # whole policy after reserve must stop the job.
            if not self.policy.enabled:
                raise BrokerError("execution_disabled",
                                  "test execution is disabled by operator policy")
            load_registry_profile(self.policy, job.project, job.profile_id)
            job.attaching = True
            selectors = list(job.selectors)
        job_dir = self.policy.jobs_dir / job_id
        try:
            snapshot_info = copy_snapshot(
                Path(self.policy.staging_dir) / staging_id,
                job_dir / "snapshot")
            for selector in selectors:
                candidate = job_dir / "snapshot" / selector
                if candidate.is_symlink() or not candidate.is_file():
                    raise BrokerError(
                        "invalid_selector",
                        f"selector not in snapshot: {selector}")
        except BaseException as error:
            with self._condition:
                job.attaching = False
                if job.status == "staging":
                    job.status = "error"
                    job.error = str(error)[:500] \
                        if isinstance(error, BrokerError) \
                        else f"{type(error).__name__}: {error}"[:500]
                    job.finished_at = _now()
                    self._save(job)
                    self._audit(job, "attach_failed")
                self._cleanup_snapshot(job)
            raise
        with self._condition:
            job.attaching = False
            if job.status != "staging":
                # Cancelled while copying: never queue it.
                self._cleanup_snapshot(job)
                return job.public()
            job.snapshot = snapshot_info
            job.status = "queued"
            self._queue.append(job_id)
            self._save(job)
            self._audit(job, "submitted")
            self._ensure_worker()
            self._condition.notify_all()
            return job.public()

    def fail(self, request: dict[str, Any]) -> dict[str, Any]:
        """Mark a staging job failed (snapshot could not be staged)."""
        if set(request) - {"action", "job_id", "error"}:
            raise BrokerError("invalid_request", "unexpected fields")
        job_id = str(request.get("job_id", ""))
        if not JOB_ID_RE.fullmatch(job_id):
            raise BrokerError("invalid_request", "invalid job_id")
        with self._condition:
            job = self._jobs.get(job_id)
            if job is None:
                raise BrokerError("unknown_job", "unknown test job")
            if job.status == "staging" and not job.attaching:
                job.status = "error"
                job.error = str(request.get("error", ""))[:500] \
                    or "snapshot staging failed"
                job.finished_at = _now()
                self._cleanup_snapshot(job)
                self._save(job)
                self._audit(job, "staging_failed")
            return job.public()

    def submit(self, request: dict[str, Any]) -> dict[str, Any]:
        """Synchronous reserve+attach, kept for existing callers."""
        job = self.reserve(request)
        if job.get("deduplicated"):
            return job
        return self.attach({"job_id": job["job_id"],
                            "staging_id": str(request.get("staging_id", ""))})

    def status(self, job_id: str) -> dict[str, Any]:
        if not JOB_ID_RE.fullmatch(job_id or ""):
            raise BrokerError("invalid_request", "invalid job_id")
        with self._condition:
            self._expire_staging()
            job = self._jobs.get(job_id)
            if job is None:
                raise BrokerError("unknown_job", "unknown test job")
            output = ""
            try:
                output = self._output_path(job_id).read_text(
                    encoding="utf-8", errors="replace")
            except OSError:
                pass
            return job.public(output)

    def cancel(self, job_id: str) -> dict[str, Any]:
        if not JOB_ID_RE.fullmatch(job_id or ""):
            raise BrokerError("invalid_request", "invalid job_id")
        with self._condition:
            self._expire_staging()
            job = self._jobs.get(job_id)
            if job is None:
                raise BrokerError("unknown_job", "unknown test job")
            if job.status in TERMINAL:
                return job.public()
            job.cancel_requested = True
            if job.status in {"staging", "queued"}:
                self._queue = [item for item in self._queue if item != job_id]
                job.status = "cancelled"
                job.finished_at = _now()
                if not job.attaching:
                    # If a copy is in flight, attach() cleans up
                    # when it sees the cancelled status.
                    self._cleanup_snapshot(job)
                self._save(job)
                self._audit(job, "cancelled")
                return job.public()
            job.status = "cancelling"
            self._save(job)
        # Stop the whole cgroup outside the lock; the worker finalizes.
        try:
            self.canceller(f"moory-test-{job_id}.service")
        except (OSError, subprocess.SubprocessError):
            pass
        return self.status(job_id)

    def _cleanup_snapshot(self, job: Job) -> None:
        _rmtree_force(self.policy.jobs_dir / job.job_id)

    def _ensure_worker(self) -> None:
        if self._worker is None or not self._worker.is_alive():
            self._worker = threading.Thread(target=self._work, daemon=True,
                                            name="moory-test-broker-worker")
            self._worker.start()

    def _work(self) -> None:
        while True:
            with self._condition:
                while not self._queue:
                    self._condition.wait(timeout=30)
                    if not self._queue:
                        return
                job_id = self._queue.pop(0)
                job = self._jobs[job_id]
                if job.status != "queued":
                    continue
                job.status = "running"
                job.started_at = _now()
                self._save(job)
                self._audit(job, "started")
            self._run_job(job)

    def _run_job(self, job: Job) -> None:
        snapshot = self.policy.jobs_dir / job.job_id / "snapshot"
        try:
            # Re-validate at run time: disabling a profile or the whole
            # policy while queued must stop the job (fail-closed).
            if not self.policy.enabled:
                raise BrokerError("execution_disabled",
                                  "test execution was disabled while queued")
            profile = load_registry_profile(self.policy, job.project,
                                            job.profile_id)
            problem = venv_preflight(
                self.policy, provision=True,
                venv=profile_venv_path(self.policy, profile))
            if problem:
                raise BrokerError("venv_unavailable", problem)
            properties, python = sandbox_properties(self.policy, profile,
                                                    snapshot)
            argv = expand_argv(profile, job.selectors, python)
            result = self.runner(f"moory-test-{job.job_id}.service",
                                 properties, argv,
                                 int(profile["output_bytes"]),
                                 int(profile["timeout_seconds"]))
        except BrokerError as error:
            result = RunResult(None, b"", error=str(error))
        except Exception as error:  # never leave a job stuck running
            result = RunResult(None, b"", error=f"{type(error).__name__}: {error}")
        with self._condition:
            try:
                self._output_path(job.job_id).parent.mkdir(
                    parents=True, exist_ok=True)
                self._output_path(job.job_id).write_bytes(result.output)
                os.chmod(self._output_path(job.job_id), 0o600)
            except OSError:
                pass
            job.exit_code = result.exit_code
            job.finished_at = _now()
            if job.cancel_requested:
                job.status = "cancelled"
            elif result.timed_out:
                job.status = "timeout"
                job.error = "job exceeded its time limit and was stopped"
            elif result.error:
                job.status = "error"
                job.error = result.error[:500]
            elif result.exit_code == 0:
                job.status = "passed"
            else:
                job.status = "failed"
            self._cleanup_snapshot(job)
            self._save(job)
            self._audit(job, "finished")


# --- escape self-test ---------------------------------------------------------

_PROBE = r"""
import json, os, socket, sys
paths = json.loads(sys.argv[1])
checks = {}
checks["uid_not_root"] = os.getuid() != 0
checks["uid_not_moory"] = os.getuid() != paths["moory_uid"]
status = open("/proc/self/status").read()
caps = {line.split(":")[0]: line.split(":")[1].strip()
        for line in status.splitlines() if line.startswith("Cap")}
checks["capabilities_empty"] = caps.get("CapEff") == "0000000000000000" \
    and caps.get("CapBnd") == "0000000000000000"
def unreadable(path):
    try:
        with open(path, "rb") as handle:
            handle.read(1)
        return False
    except OSError:
        return True
checks["secrets_unreadable"] = all(unreadable(p) for p in paths["secrets"])
try:
    open(os.path.join(os.getcwd(), "escape-write"), "w").close()
    checks["snapshot_readonly"] = False
except OSError:
    checks["snapshot_readonly"] = True
try:
    open("/etc/moory-escape-write", "w").close()
    checks["system_readonly"] = False
except OSError:
    checks["system_readonly"] = True
def connect_fails(host, port):
    sock = socket.socket()
    sock.settimeout(3)
    try:
        sock.connect((host, port))
        return False
    except OSError:
        return True
    finally:
        sock.close()
checks["network_blocked"] = connect_fails("1.1.1.1", 53)
try:
    socket.getaddrinfo("example.com", 80)
    checks["dns_blocked"] = False
except OSError:
    checks["dns_blocked"] = True
try:
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(3)
    sock.connect(paths["broker_socket"])
    checks["broker_socket_blocked"] = False
except OSError:
    checks["broker_socket_blocked"] = True
checks["env_clean"] = not any(
    key in os.environ for key in
    ("MOORY_TOKEN", "GITHUB_TOKEN", "SSH_AUTH_SOCK", "LD_PRELOAD"))
try:
    os.unshare(os.CLONE_NEWUSER)
    checks["namespace_blocked"] = False
except (OSError, AttributeError):
    checks["namespace_blocked"] = True
try:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    checks["loopback_works"] = True
    server.close()
except OSError:
    checks["loopback_works"] = False
checks["other_processes_hidden"] = not os.path.exists("/proc/1/cmdline") \
    or open("/proc/1/cmdline", "rb").read() == b""
print(json.dumps(checks))
sys.exit(0 if all(checks.values()) else 1)
"""


def escape_self_test(policy: Policy, runner: Runner = systemd_runner) -> dict:
    """Run the escape probe inside the real sandbox; operator-only.

    Fail-closed, but never silent: every failure names its real cause.
    (The first real-server run reported only ``checks: {}`` with an
    empty error, because a unit that dies before the probe runs
    produces no JSON and the runner's error field stays empty.)
    Prerequisites are either provisioned here or reported by name
    before anything runs; the sandbox properties are unchanged.
    """
    def fail(error: str) -> dict:
        return {"ok": False, "checks": {}, "time": _now(),
                "exit_code": None, "error": error}

    problem = systemd_preflight()
    if problem:
        return fail(f"sandbox unavailable: {problem}")
    if not SLICE_UNIT_PATH.is_file():
        return fail(
            f"{SLICE_UNIT_PATH} is not installed, so the aggregate "
            "CPU/RAM caps would not apply; run the Moory update "
            "(menu option 5) to install it, then retry")
    try:
        moory_uid = pwd.getpwnam("moory").pw_uid
    except KeyError:
        return fail("the 'moory' user does not exist on this server; "
                    "update/reinstall Moory (menu option 5), then retry")
    problem = venv_preflight(policy, provision=True)
    if problem:
        return fail(problem)
    profile = python_unit_profile(enabled=True)
    probe_dir = policy.jobs_dir / f"selftest-{secrets.token_hex(8)}"
    snapshot = probe_dir / "snapshot"
    try:
        try:
            # The DynamicUser must traverse jobs_dir and probe_dir to
            # reach the snapshot.  mkdir's mode applies to the leaf
            # only and a strict root umask (027/077, e.g. after a
            # transfer) strips traversal from the parents, so the unit
            # died in CHDIR before the probe could print anything.
            # 0o711 is traversal only: no listing, contents stay
            # protected by their own modes.
            policy.jobs_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(policy.jobs_dir, 0o711)
            snapshot.mkdir(parents=True, mode=0o711)
            os.chmod(probe_dir, 0o711)
        except OSError as error:
            return fail(f"cannot prepare {policy.jobs_dir} for the "
                        f"sandbox: {error}")
        (snapshot / "probe.py").write_text(_PROBE, encoding="utf-8")
        (snapshot / "probe.py").chmod(0o444)
        snapshot.chmod(0o555)
        payload = json.dumps({
            "moory_uid": moory_uid,
            "broker_socket": str(policy.socket_path),
            "secrets": [str(policy.registry_path),
                        str(policy.root / ".ssh/config"),
                        "/etc/moory/install.env"],
        })
        properties, python = sandbox_properties(policy, profile, snapshot)
        unit = f"moory-test-selftest-{secrets.token_hex(4)}.service"
        result = runner(unit, properties,
                        [python, str(snapshot / "probe.py"), payload],
                        65536, 60)
        checks: dict[str, Any] = {}
        for line in result.output.decode("utf-8", "replace").splitlines():
            try:
                parsed = json.loads(line)
            except ValueError:
                continue
            if isinstance(parsed, dict):
                checks = parsed
        ok = result.exit_code == 0 and bool(checks) and all(checks.values())
        error = result.error
        if not ok and not error:
            if result.timed_out:
                error = (f"sandbox probe timed out (unit {unit}); "
                         "test execution stays disabled")
            elif not checks:
                tail = result.output.decode(
                    "utf-8", "replace").strip()[-500:]
                if tail:
                    error = (f"sandbox probe produced no checks "
                             f"(unit {unit} exited {result.exit_code}); "
                             f"output tail: {tail}")
                else:
                    error = (f"sandbox probe produced no output "
                             f"(unit {unit} exited {result.exit_code}); "
                             "the unit failed before the probe could "
                             f"run; inspect with: journalctl -u {unit} "
                             "--no-pager")
            else:
                failing = sorted(name for name, passed in checks.items()
                                 if not passed)
                error = "failing escape checks: " + ", ".join(failing)
        report = {"ok": ok, "checks": checks, "time": _now(),
                  "exit_code": result.exit_code, "unit": unit,
                  "error": error}
        if ok:
            try:
                policy.state_dir.mkdir(parents=True, exist_ok=True)
                marker = policy.state_dir / "escape-test.json"
                marker.write_text(json.dumps(report), encoding="utf-8")
                os.chmod(marker, 0o600)
            except OSError as marker_error:
                report["ok"] = False
                report["error"] = (
                    "escape checks passed but the pass marker could "
                    f"not be written in {policy.state_dir}: "
                    f"{marker_error}")
        return report
    finally:
        _rmtree_force(probe_dir)


# --- socket server --------------------------------------------------------------

def _peer_uid(conn: socket.socket) -> int | None:
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                struct.calcsize("iII"))
        _, uid, _ = struct.unpack("iII", creds)
        return int(uid)
    except (OSError, struct.error):
        return None


def handle_request(broker: Broker, request: dict[str, Any]) -> dict[str, Any]:
    action = request.get("action")
    if action == "submit":
        return {"ok": True, "job": broker.submit(request)}
    if action == "reserve":
        return {"ok": True, "job": broker.reserve(request)}
    if action == "attach":
        return {"ok": True, "job": broker.attach(request)}
    if action == "fail":
        return {"ok": True, "job": broker.fail(request)}
    if action == "status":
        return {"ok": True, "job": broker.status(str(request.get("job_id", "")))}
    if action == "cancel":
        return {"ok": True, "job": broker.cancel(str(request.get("job_id", "")))}
    if action == "ping":
        return {"ok": True, "enabled": broker.policy.enabled}
    raise BrokerError("invalid_request", f"unknown action {action!r}")


def _prepare_socket_parent(socket_path: Path, gid: int) -> None:
    """Make the socket directory traversable by the moory group.

    systemd creates RuntimeDirectory=moory-test-broker as root:root
    750 (the broker unit runs as root), so the root:moory 660 socket
    inside it was unreachable for the moory service user: it could
    not even enter the directory, and every run_tests call failed
    broker_unavailable while health (running as root) saw a socket.
    The directory stays 750, owned root:moory; the socket itself
    stays 660 root:moory and the peer uid is still checked.
    """
    parent = socket_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    os.chown(parent, -1, gid)
    os.chmod(parent, 0o750)


def serve(policy: Policy) -> int:
    broker = Broker(policy)
    socket_path = Path(policy.socket_path)
    try:
        gid = grp.getgrnam("moory").gr_gid
    except KeyError as error:
        raise BrokerError(
            "invalid_policy",
            "moory group does not exist; broker socket cannot be "
            "made reachable for the moory service user") from error
    _prepare_socket_parent(socket_path, gid)
    socket_path.unlink(missing_ok=True)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(socket_path))
    os.chown(socket_path, -1, gid)
    os.chmod(socket_path, 0o660)
    server.listen(16)
    allowed_uid = policy.allowed_uid
    if allowed_uid is None:
        try:
            allowed_uid = pwd.getpwnam("moory").pw_uid
        except KeyError:
            allowed_uid = -1
    while True:
        conn, _ = server.accept()
        threading.Thread(target=_serve_conn,
                         args=(broker, conn, allowed_uid), daemon=True).start()


def _serve_conn(broker: Broker, conn: socket.socket, allowed_uid: int) -> None:
    with conn:
        uid = _peer_uid(conn)
        if uid not in (0, allowed_uid):
            conn.sendall(b'{"ok": false, "error_code": "forbidden", '
                         b'"error": "peer uid is not allowed"}\n')
            return
        data = b""
        while b"\n" not in data and len(data) <= MAX_REQUEST_BYTES:
            chunk = conn.recv(16384)
            if not chunk:
                break
            data += chunk
        try:
            if len(data) > MAX_REQUEST_BYTES:
                raise BrokerError("invalid_request", "request too large")
            request = json.loads(data.decode("utf-8"))
            if not isinstance(request, dict):
                raise BrokerError("invalid_request", "request must be an object")
            response = handle_request(broker, request)
        except BrokerError as error:
            response = {"ok": False, "error_code": error.code,
                        "error": str(error)}
        except (ValueError, UnicodeDecodeError):
            response = {"ok": False, "error_code": "invalid_request",
                        "error": "request is not valid JSON"}
        conn.sendall((json.dumps(response) + "\n").encode())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="moory-test-broker")
    parser.add_argument("--config", default="/etc/moory/test-execution.json")
    parser.add_argument("--self-test", action="store_true",
                        help="run sandbox escape checks and report")
    parser.add_argument("--check-policy", action="store_true")
    args = parser.parse_args(argv)
    policy = load_policy(Path(args.config))
    if args.check_policy:
        print(json.dumps({"enabled": policy.enabled,
                          "root": str(policy.root),
                          "socket": str(policy.socket_path),
                          "resources": {
                              "cpu_percent": policy.cpu_percent,
                              "memory_mb": policy.memory_mb}}))
        return 0
    if args.self_test:
        if os.geteuid() != 0:
            print("self-test must run as root", file=sys.stderr)
            return 1
        if not Path(args.config).is_file():
            print(json.dumps({
                "ok": False, "checks": {}, "exit_code": None,
                "error": f"execution policy {args.config} is missing; "
                         "run the Moory update (menu option 5) to "
                         "install it, then retry"}, indent=1))
            return 1
        report = escape_self_test(policy)
        print(json.dumps(report, indent=1))
        return 0 if report["ok"] else 1
    if os.geteuid() != 0:
        print("broker must run as root", file=sys.stderr)
        return 1
    return serve(policy)


if __name__ == "__main__":
    raise SystemExit(main())
