"""Operator activation for sandboxed test execution.

Installed root-owned beside the broker.  Every registered Python
project that carries tests may receive the ``python-unit`` profile
(Android/non-Python projects are detected and skipped), and only
after a fresh passing escape self-test on the same server.
Provisioning (creating each project's own venv, with network) is a
separate operator step from running tests (offline sandbox), the
same lifecycle split devcontainers use; environments are reused
while their dependency fingerprint is unchanged and rebuilt when it
changes, the tox pattern.  CPU/RAM allocation is the operator's menu choice
(default 1 core / 1024 MB, minimum 0.25 core / 256 MB, maximum the
server capacity), stored in ``/etc/moory/test-resources.json`` beside
the policy so it transfers with Moory's settings while the enabled
policy itself does not.  This module only edits the registry, policy
and resources files atomically; the ``moory test-execution`` CLI
orchestrates self-test, systemd and health checks around it.  Nothing
here runs on install or update.
"""
from __future__ import annotations

import argparse
import grp
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from test_profiles import (
        DEFAULT_CPU_PERCENT, DEFAULT_MEMORY_MB, MIN_CPU_PERCENT,
        MIN_MEMORY_MB, ProfileError, default_resources, parse_cpu_cores,
        parse_memory_mb, python_unit_profile, server_capacity,
        validate_resources, validate_test_profiles)
except ImportError:
    from moory.test_profiles import (
        DEFAULT_CPU_PERCENT, DEFAULT_MEMORY_MB, MIN_CPU_PERCENT,
        MIN_MEMORY_MB, ProfileError, default_resources, parse_cpu_cores,
        parse_memory_mb, python_unit_profile, server_capacity,
        validate_resources, validate_test_profiles)

# Projects whose dependencies already live in Moory's own venv keep
# that shape; every other Python project gets a dedicated venv under
# <root>/test-venvs/<id>, provisioned by the operator from the menu.
LEGACY_SHARED_VENV_PROJECTS = ("dv-moory", "dv-lab")
# Large suites run explicit selectors only, so one job cannot occupy
# the single server slot with a full discover.
SELECTORS_REQUIRED_TEST_COUNT = 40
PROFILE_ID = "python-unit"
FINGERPRINT_FILENAME = ".moory-venv-fingerprint"
_REQUIREMENT_FILES = ("requirements.txt", "requirements-dev.txt",
                      "dev-requirements.txt")
_ANDROID_MARKERS = ("build.gradle", "build.gradle.kts",
                    "settings.gradle", "settings.gradle.kts",
                    "AndroidManifest.xml")
# Plain PEP 508 specifiers only: no pip options, no shell characters.
_SPECIFIER_RE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9_.-]*(\[[A-Za-z0-9_,.-]+\])?\s*"
    r"((===|==|>=|<=|~=|!=|>|<)\s*[A-Za-z0-9_.!+*-]+"
    r"(\s*,\s*(===|==|>=|<=|~=|!=|>|<)\s*[A-Za-z0-9_.!+*-]+)*)?"
    r"(\s*;\s*[A-Za-z0-9_ .()=<>!~'\"-]+)?\Z")
MARKER_MAX_AGE = timedelta(days=30)
RESOURCES_FILENAME = "test-resources.json"
SLICE_DROPIN = "/etc/systemd/system/moory-tests.slice.d/10-resources.conf"


class ActivationError(RuntimeError):
    pass


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _repair_root_owned(path: Path, mode: int) -> None:
    """Keep operator files readable by the moory service group.

    Activation runs as root and rewrites the registry/policy/resources
    atomically.  A plain ``os.replace`` of a fresh root-owned temp file
    silently changed ``projects.json`` from ``root:moory`` 640 to
    ``root:root`` 640 on the real server; after the rollback rewrite
    the service crash-looped on PermissionError.  When running as
    root, every rewritten operator file is therefore forced back to
    ``root:moory`` with the intended mode *before* the atomic replace,
    so no instant exists where the service cannot read it.  The
    registry parent (``config/``) is repaired the same way
    (``root:moory`` 750) so traversal cannot be lost either.
    Non-root runs (tests) keep the caller's ownership.
    """
    if os.geteuid() != 0:
        return
    try:
        gid = grp.getgrnam("moory").gr_gid
    except KeyError:
        return
    os.chown(path, 0, gid)
    os.chmod(path, mode)
    if path.name == "projects.json":
        parent = path.parent
        if parent.is_dir() and not parent.is_symlink():
            os.chown(parent, 0, gid)
            os.chmod(parent, 0o750)


def _write_json_atomic(path: Path, payload: Any, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n",
                   encoding="utf-8")
    os.chmod(tmp, mode)
    _repair_root_owned(tmp, mode)
    os.replace(tmp, path)
    _repair_root_owned(path, mode)


def _write_text_atomic(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def default_resources_path(policy_path: Path) -> Path:
    return Path(policy_path).with_name(RESOURCES_FILENAME)


# --- operator resource allocation ------------------------------------------

def read_resources(resources_path: Path) -> dict[str, int]:
    """Stored allocation, or the default when never set.

    A present-but-invalid file is an operator error, raised loudly
    instead of silently falling back (the broker separately fails
    closed on it).  Values above this server's capacity are returned
    as stored -- that happens after a transfer to a smaller server --
    and callers clamp/report them.
    """
    if not Path(resources_path).exists():
        return default_resources()
    raw = _read_json(Path(resources_path), None)
    if not isinstance(raw, dict) or set(raw) != {"cpu_percent", "memory_mb"}:
        raise ActivationError(
            f"{resources_path} must contain exactly cpu_percent and "
            "memory_mb; fix it or set the allocation again from the menu")
    cpu_percent, memory_mb = raw["cpu_percent"], raw["memory_mb"]
    if (not isinstance(cpu_percent, int) or isinstance(cpu_percent, bool)
            or not isinstance(memory_mb, int)
            or isinstance(memory_mb, bool)
            or cpu_percent < MIN_CPU_PERCENT or memory_mb < MIN_MEMORY_MB):
        raise ActivationError(
            f"{resources_path} is below the minimum allocation "
            f"({MIN_CPU_PERCENT / 100:g} core / {MIN_MEMORY_MB} MB); "
            "set the allocation again from the menu")
    return {"cpu_percent": cpu_percent, "memory_mb": memory_mb}


def resources_info(resources_path: Path,
                   capacity: dict[str, int] | None = None) -> dict[str, Any]:
    """Everything the menu shows: capacity, current, default, min, max."""
    capacity = capacity or server_capacity()
    current = read_resources(resources_path)
    exceeds = (current["cpu_percent"] > capacity["cpu_percent"]
               or current["memory_mb"] > capacity["memory_mb"])
    return {
        "server": {"cpu_cores": capacity["cpu_cores"],
                   "memory_mb": capacity["memory_mb"]},
        "current": {**current, "cpu_cores": current["cpu_percent"] / 100},
        "default": {"cpu_percent": DEFAULT_CPU_PERCENT,
                    "cpu_cores": DEFAULT_CPU_PERCENT / 100,
                    "memory_mb": DEFAULT_MEMORY_MB},
        "minimum": {"cpu_percent": MIN_CPU_PERCENT,
                    "cpu_cores": MIN_CPU_PERCENT / 100,
                    "memory_mb": MIN_MEMORY_MB},
        "maximum": {"cpu_percent": capacity["cpu_percent"],
                    "cpu_cores": capacity["cpu_cores"],
                    "memory_mb": capacity["memory_mb"]},
        "exceeds_capacity": exceeds,
        "effective": {
            "cpu_percent": min(current["cpu_percent"],
                               capacity["cpu_percent"]),
            "memory_mb": min(current["memory_mb"], capacity["memory_mb"]),
        },
    }


def format_resources(info: dict[str, Any]) -> str:
    """Human lines for the menu; numbers come from resources_info."""
    server, current = info["server"], info["current"]
    default, minimum, maximum = info["default"], info["minimum"], \
        info["maximum"]
    lines = [
        f"Server capacity:    {server['cpu_cores']} CPU core(s), "
        f"{server['memory_mb']} MB RAM",
        f"Current allocation: {current['cpu_cores']:g} core, "
        f"{current['memory_mb']} MB RAM",
        f"Default allocation: {default['cpu_cores']:g} core, "
        f"{default['memory_mb']} MB RAM",
        f"Minimum allocation: {minimum['cpu_cores']:g} core, "
        f"{minimum['memory_mb']} MB RAM",
        f"Maximum allocation: {maximum['cpu_cores']:g} core(s), "
        f"{maximum['memory_mb']} MB RAM (server capacity)",
    ]
    if info["exceeds_capacity"]:
        effective = info["effective"]
        lines.append(
            "Warning: the stored allocation exceeds this server "
            "(transferred from a larger server?); effective allocation "
            f"is clamped to {effective['cpu_percent'] / 100:g} core, "
            f"{effective['memory_mb']} MB RAM until you set a new one.")
    return "\n".join(lines)


def write_slice_dropin(dropin_path: Path, allocation: dict[str, int],
                       capacity: dict[str, int] | None = None) -> None:
    """Aggregate slice caps follow the allocation (clamped to capacity).

    The per-job unit properties are the primary enforcement; the slice
    is defense in depth so even a broker bug cannot exceed the
    operator's allocation in aggregate.
    """
    capacity = capacity or server_capacity()
    cpu_percent = min(allocation["cpu_percent"], capacity["cpu_percent"])
    memory_mb = min(allocation["memory_mb"], capacity["memory_mb"])
    _write_text_atomic(
        Path(dropin_path),
        "# Written by `moory test-execution` from the operator's\n"
        "# resource allocation; edit via the Moory menu, not by hand.\n"
        "[Slice]\n"
        f"MemoryMax={memory_mb}M\n"
        f"CPUQuota={cpu_percent}%\n")


def set_resources(registry_path: Path, policy_path: Path,
                  cpu_percent: int, memory_mb: int,
                  resources_path: Path | None = None,
                  capacity: dict[str, int] | None = None,
                  slice_dropin: Path | None = None) -> dict[str, Any]:
    """Validate and persist the operator allocation; update profiles.

    Rejects below-minimum and above-capacity values before writing
    anything.  Existing python-unit profiles (enabled or not) are
    rewritten to the new allocation so the broker's
    lowest-of-profile/allocation/capacity rule yields exactly it.
    """
    capacity = capacity or server_capacity()
    resources_path = resources_path or default_resources_path(policy_path)
    try:
        allocation = validate_resources(cpu_percent, memory_mb, capacity)
    except ProfileError as error:
        raise ActivationError(str(error)) from error
    registry = _read_json(registry_path, None)
    if Path(registry_path).exists() and not isinstance(registry, dict):
        raise ActivationError("project registry cannot be read")
    updated = []
    if isinstance(registry, dict):
        for name in sorted(registry):
            config = registry.get(name)
            if not isinstance(config, dict) or not isinstance(
                    config.get("test_profiles"), dict) \
                    or PROFILE_ID not in config["test_profiles"]:
                continue
            profiles = dict(config["test_profiles"])
            profile = dict(profiles[PROFILE_ID])
            profile.update(allocation)
            profiles[PROFILE_ID] = profile
            try:
                validate_test_profiles(profiles)
            except ProfileError as error:
                raise ActivationError(str(error)) from error
            config = dict(config)
            config["test_profiles"] = profiles
            registry[name] = config
            updated.append(name)
    # Registry first: a crash between writes leaves the old (lower or
    # equal effective) allocation in force, never a wider one.
    if updated:
        _write_json_atomic(registry_path, registry)
    _write_json_atomic(resources_path, allocation)
    if slice_dropin is not None:
        write_slice_dropin(slice_dropin, allocation, capacity)
    return {"resources": resources_info(resources_path, capacity),
            "updated_projects": updated}


def apply_resources(policy_path: Path,
                    resources_path: Path | None = None,
                    capacity: dict[str, int] | None = None,
                    slice_dropin: Path | None = None) -> dict[str, Any]:
    """Re-apply the stored allocation to the slice (after transfer)."""
    resources_path = resources_path or default_resources_path(policy_path)
    allocation = read_resources(resources_path)
    if slice_dropin is not None:
        write_slice_dropin(slice_dropin, allocation, capacity)
    return {"resources": resources_info(resources_path, capacity)}


def check_escape_marker(marker_path: Path,
                        now: datetime | None = None) -> dict[str, Any]:
    """Require a fresh, fully passing escape self-test marker."""
    marker = _read_json(marker_path, None)
    if not isinstance(marker, dict) or marker.get("ok") is not True:
        raise ActivationError(
            "escape self-test has not passed on this server; run "
            "`moory test-execution self-test` first")
    checks = marker.get("checks")
    if not isinstance(checks, dict) or not checks \
            or not all(value is True for value in checks.values()):
        raise ActivationError("escape self-test marker has failing checks")
    try:
        when = datetime.fromisoformat(str(marker.get("time", "")))
    except ValueError as error:
        raise ActivationError("escape self-test marker has no valid time") \
            from error
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    if now - when > MARKER_MAX_AGE or when - now > timedelta(minutes=5):
        raise ActivationError(
            "escape self-test marker is stale; re-run "
            "`moory test-execution self-test`")
    return marker


# --- automatic Python-project detection + venv provisioning -----------
#
# Patterns borrowed (no code copied): tox/nox give each project an
# isolated environment and reuse it until its dependencies change;
# uv shows a fast venv+install path when present (stdlib venv+pip is
# the fallback, no new hard dependency); Bazel's declared-inputs rule
# means only declared dependency files are installed, never whatever
# happens to be on the system; devcontainers split provisioning
# (operator, network allowed) from running (sandbox, offline).

def venv_id_for(project: str) -> str:
    """Identifier for a project's dedicated venv directory."""
    ident = re.sub(r"[^a-z0-9_-]+", "-", project.lower()).strip("-_")
    if not ident or not ident[0].isalpha():
        ident = "p-" + ident
    return ident[:32].rstrip("-_") or "project"


def _project_path(root: Path, name: str, config: Any) -> Path:
    raw = config.get("path") if isinstance(config, dict) else ""
    if isinstance(raw, str) and raw:
        return Path(raw)
    return Path(root) / "repos" / name


def _count_test_files(repo: Path) -> int:
    count = 0
    tests_dir = repo / "tests"
    if tests_dir.is_dir() and not tests_dir.is_symlink():
        for _path in tests_dir.rglob("test_*.py"):
            count += 1
            if count > 1000:
                break
    return count


def dependency_specifiers(repo: Path) -> tuple[list[str], list[str]]:
    """Declared dependencies only; returns (specifiers, warnings).

    requirements*.txt lines and pyproject [project] dependencies are
    read as data.  setup.py is never executed to learn dependencies.
    """
    specifiers: list[str] = []
    warnings: list[str] = []
    for filename in _REQUIREMENT_FILES:
        path = repo / filename
        if not path.is_file() or path.is_symlink():
            continue
        for line in path.read_text(encoding="utf-8",
                                   errors="replace").splitlines():
            item = line.split(" #", 1)[0].strip()
            if not item or item.startswith("#"):
                continue
            if item.startswith("-"):
                warnings.append(
                    f"{filename}: option line ignored: {item[:60]}")
                continue
            specifiers.append(item)
    pyproject = repo / "pyproject.toml"
    if pyproject.is_file() and not pyproject.is_symlink():
        try:
            try:
                import tomllib
            except ModuleNotFoundError:  # Python 3.10
                import tomli as tomllib
            data = tomllib.loads(pyproject.read_text(
                encoding="utf-8", errors="replace"))
        except Exception as error:  # malformed pyproject: warn, not fatal
            warnings.append(f"pyproject.toml unreadable: {error}")
            data = {}
        project = data.get("project") or {}
        groups = [project.get("dependencies") or []]
        optional = project.get("optional-dependencies") or {}
        for key in ("test", "tests", "dev", "development"):
            groups.append(optional.get(key) or [])
        dep_groups = data.get("dependency-groups") or {}
        for key in ("test", "tests", "dev", "development"):
            groups.append(dep_groups.get(key) or [])
        for group in groups:
            if isinstance(group, list):
                specifiers.extend(str(item).strip() for item in group
                                  if isinstance(item, str) and item.strip())
    if (repo / "setup.py").is_file() and not specifiers:
        warnings.append("setup.py dependencies are not auto-installed; "
                        "declare them in requirements.txt/pyproject.toml")
    clean: list[str] = []
    for item in specifiers:
        if _SPECIFIER_RE.fullmatch(item):
            if item not in clean:
                clean.append(item)
        else:
            warnings.append(f"dependency ignored (not a plain "
                            f"specifier): {item[:60]}")
    return clean, warnings


def detect_project(root: Path, name: str, config: Any) -> dict[str, Any]:
    """Classify one registered project for test execution."""
    repo = _project_path(root, name, config)
    info: dict[str, Any] = {"project": name, "path": str(repo),
                            "python_tests": False, "test_count": 0,
                            "reason": "", "venv": "",
                            "selectors_required": False,
                            "dependencies": [], "warnings": []}
    if not repo.is_dir():
        info["reason"] = "repository clone not found on this server"
        return info
    info["test_count"] = _count_test_files(repo)
    if info["test_count"] == 0:
        android = any((repo / marker).exists()
                      or (repo / "app" / marker).exists()
                      for marker in _ANDROID_MARKERS)
        info["reason"] = ("Android project: no Python tests"
                          if android else "no Python tests found")
        return info
    info["python_tests"] = True
    info["selectors_required"] = \
        info["test_count"] > SELECTORS_REQUIRED_TEST_COUNT
    if name not in LEGACY_SHARED_VENV_PROJECTS:
        info["venv"] = venv_id_for(name)
    deps, warnings = dependency_specifiers(repo)
    info["dependencies"] = deps
    info["warnings"] = warnings
    return info


def detect_projects(registry_path: Path) -> list[dict[str, Any]]:
    registry = _read_json(registry_path, None)
    if not isinstance(registry, dict):
        raise ActivationError("project registry cannot be read")
    root = Path(registry_path).parent.parent
    return [detect_project(root, name, registry[name])
            for name in sorted(registry)]


def _venv_ready(root: Path, venv_id: str) -> bool:
    if not venv_id:
        return True
    venv = Path(root) / "test-venvs" / venv_id
    return (not venv.is_symlink()
            and (venv / "pyvenv.cfg").is_file()
            and (venv / "bin/python").exists())


def _fingerprint(specifiers: list[str], creator: Path) -> str:
    digest = hashlib.sha256()
    digest.update(sys.version.encode())
    digest.update(str(creator).encode())
    for item in sorted(specifiers):
        digest.update(item.encode())
        digest.update(b"\n")
    return digest.hexdigest()


def _make_readable(tree: Path) -> None:
    """Sandbox DynamicUser must read/traverse the venv (a+rX)."""
    for dirpath, dirnames, filenames in os.walk(tree):
        os.chmod(dirpath, 0o755)
        for filename in filenames:
            path = Path(dirpath) / filename
            if path.is_symlink():
                continue
            mode = path.stat().st_mode
            os.chmod(path, 0o755 if mode & 0o111 else 0o644)


def provision_project(root: Path, info: dict[str, Any],
                      runner: Any = None) -> dict[str, Any]:
    """Create/refresh one project's dedicated venv (operator step).

    Network is used only here, never in the sandbox.  Reused while
    the dependency fingerprint is unchanged; rebuilt atomically
    (temp directory, then rename) when it changes.
    """
    result = {"project": info["project"], "venv": info["venv"],
              "status": "skipped", "detail": info.get("reason", "")}
    if not info["python_tests"]:
        return result
    if not info["venv"]:
        result.update(status="shared",
                      detail="uses Moory's own environment")
        return result
    run = runner or (lambda cmd: subprocess.run(
        cmd, capture_output=True, text=True, timeout=900))
    venvs_dir = Path(root) / "test-venvs"
    venvs_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(venvs_dir, 0o711)
    target = venvs_dir / info["venv"]
    creator = Path(root) / "venv/bin/python"
    if not creator.exists():
        creator = Path(sys.executable)
    fingerprint = _fingerprint(info["dependencies"], creator)
    marker = target / FINGERPRINT_FILENAME
    if _venv_ready(root, info["venv"]) and marker.is_file() \
            and marker.read_text(encoding="utf-8").strip() == fingerprint:
        result.update(status="reused",
                      detail="environment up to date")
        return result
    staging = venvs_dir / f".tmp-{info['venv']}-{os.getpid()}"
    if staging.exists():
        shutil.rmtree(staging)
    uv = shutil.which("uv")
    try:
        if uv:
            created = run([uv, "venv", "--python", str(creator),
                           str(staging)])
        else:
            created = run([str(creator), "-m", "venv", str(staging)])
        if created.returncode != 0:
            raise ActivationError(
                f"venv creation failed: "
                f"{(created.stderr or created.stdout or '')[-300:]}")
        if info["dependencies"]:
            if uv:
                installed = run([uv, "pip", "install", "--python",
                                 str(staging / "bin/python"),
                                 *info["dependencies"]])
            else:
                installed = run([str(staging / "bin/python"), "-m",
                                 "pip", "install", "--quiet",
                                 *info["dependencies"]])
            if installed.returncode != 0:
                raise ActivationError(
                    f"dependency install failed: "
                    f"{(installed.stderr or installed.stdout or '')[-300:]}")
        (staging / FINGERPRINT_FILENAME).write_text(
            fingerprint + "\n", encoding="utf-8")
        _make_readable(staging)
        old = venvs_dir / f".old-{info['venv']}-{os.getpid()}"
        if target.exists():
            os.replace(target, old)
        try:
            os.replace(staging, target)
        except OSError:
            if old.exists() and not target.exists():
                os.replace(old, target)
            raise
        if old.exists():
            shutil.rmtree(old, ignore_errors=True)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    result.update(status="created",
                  detail=f"{len(info['dependencies'])} declared "
                         f"dependencies installed")
    return result


def provision_projects(registry_path: Path,
                       runner: Any = None) -> dict[str, Any]:
    """Provision every detected Python project; report each outcome."""
    root = Path(registry_path).parent.parent
    outcomes = []
    for info in detect_projects(registry_path):
        try:
            outcome = provision_project(root, info, runner=runner)
        except Exception as error:  # one project must not block others
            outcome = {"project": info["project"], "venv": info["venv"],
                       "status": "failed", "detail": str(error)[:300]}
        outcome["warnings"] = info["warnings"]
        outcomes.append(outcome)
    return {"provisioned": outcomes}


def enable(registry_path: Path, policy_path: Path, marker_path: Path,
           projects: list[str] | None = None,
           now: datetime | None = None,
           resources_path: Path | None = None,
           capacity: dict[str, int] | None = None) -> dict[str, Any]:
    """Enable python-unit for detected Python projects.

    With no explicit list, every registered Python project with
    tests whose environment is provisioned is enabled; the rest are
    reported as skipped with the reason (Android, no tests, or venv
    not provisioned yet -- menu option 11 provisions first).
    """
    check_escape_marker(marker_path, now=now)
    resources_path = resources_path or default_resources_path(policy_path)
    allocation = read_resources(resources_path)
    try:
        validate_resources(allocation["cpu_percent"],
                           allocation["memory_mb"], capacity)
    except ProfileError as error:
        raise ActivationError(
            f"{error}; set an allocation for this server first "
            "(menu option 12, or `moory test-execution resources`)") \
            from error
    registry = _read_json(registry_path, None)
    if not isinstance(registry, dict):
        raise ActivationError("project registry cannot be read")
    root = Path(registry_path).parent.parent
    detected = {info["project"]: info
                for info in detect_projects(registry_path)}
    skipped: list[dict[str, str]] = []
    if projects:
        unknown = [name for name in projects if name not in registry]
        if unknown:
            raise ActivationError(f"projects not registered: {unknown}")
        chosen = list(projects)
        for name in chosen:
            info = detected[name]
            if not info["python_tests"]:
                raise ActivationError(
                    f"{name} cannot enable test execution: "
                    f"{info['reason']}")
            if not _venv_ready(root, info["venv"]):
                raise ActivationError(
                    f"{name} needs its environment first: run menu "
                    f"option 11 (it provisions "
                    f"{root}/test-venvs/{info['venv']} itself), "
                    "then enable again (nothing was changed)")
    else:
        chosen = []
        for name in sorted(detected):
            info = detected[name]
            if not info["python_tests"]:
                skipped.append({"project": name,
                                "reason": info["reason"]})
            elif not _venv_ready(root, info["venv"]):
                skipped.append({
                    "project": name,
                    "reason": "environment not provisioned yet "
                              "(menu option 11 provisions it)"})
            else:
                chosen.append(name)
        if not chosen:
            raise ActivationError(
                "no Python project with tests is ready; run menu "
                "option 11 so environments are provisioned first")
    for name in chosen:
        info = detected[name]
        config = dict(registry[name])
        profiles = dict(config.get("test_profiles") or {})
        existing = profiles.get(PROFILE_ID) or {}
        # Preserve an existing profile shape (legacy shared venv);
        # new projects get their dedicated venv + selector policy.
        venv = existing.get("venv", info["venv"])
        selectors_required = existing.get(
            "selectors_required", info["selectors_required"])
        profiles[PROFILE_ID] = python_unit_profile(
            enabled=True, **allocation, venv=venv,
            selectors_required=bool(selectors_required))
        validate_test_profiles(profiles)
        config["test_profiles"] = profiles
        registry[name] = config
    policy = _read_json(policy_path, {})
    if not isinstance(policy, dict):
        policy = {}
    policy["enabled"] = True
    policy.setdefault("root", "/srv/moory")
    _write_json_atomic(registry_path, registry)
    _write_json_atomic(policy_path, policy)
    return {"enabled": True, "projects": chosen, "skipped": skipped,
            "profile": PROFILE_ID,
            "caps": {**allocation,
                     "timeout_seconds": 300, "network": "none",
                     "max_concurrent_jobs": 1}}

def disable(registry_path: Path, policy_path: Path,
            resources_path: Path | None = None) -> dict[str, Any]:
    """Disable policy and the python-unit profile everywhere it was set.

    The operator allocation is preserved for the next enable.
    """
    resources_path = resources_path or default_resources_path(policy_path)
    try:
        allocation = read_resources(resources_path)
    except ActivationError:
        allocation = default_resources()
    registry = _read_json(registry_path, {})
    changed = []
    if isinstance(registry, dict):
        for name in sorted(registry):
            config = registry.get(name)
            if isinstance(config, dict) and isinstance(
                    config.get("test_profiles"), dict) \
                    and PROFILE_ID in config["test_profiles"]:
                profiles = dict(config["test_profiles"])
                # Flip enabled only: rewriting from scratch would
                # drop the project's venv/selectors shape (dv_bot).
                profile = dict(profiles[PROFILE_ID])
                profile["enabled"] = False
                profile.update(allocation)
                profiles[PROFILE_ID] = profile
                validate_test_profiles(profiles)
                config = dict(config)
                config["test_profiles"] = profiles
                registry[name] = config
                changed.append(name)
        if changed:
            _write_json_atomic(registry_path, registry)
    policy = _read_json(policy_path, {})
    if not isinstance(policy, dict):
        policy = {}
    policy["enabled"] = False
    policy.setdefault("root", "/srv/moory")
    _write_json_atomic(policy_path, policy)
    return {"enabled": False, "projects": changed, "profile": PROFILE_ID}


def status(registry_path: Path, policy_path: Path,
           marker_path: Path,
           resources_path: Path | None = None,
           capacity: dict[str, int] | None = None) -> dict[str, Any]:
    registry = _read_json(registry_path, {})
    policy = _read_json(policy_path, {})
    marker = _read_json(marker_path, None)
    resources_path = resources_path or default_resources_path(policy_path)
    try:
        info = resources_info(resources_path, capacity)
        caps = dict(info["effective"])
    except ActivationError as error:
        info = {"error": str(error)}
        caps = default_resources()
    projects = {}
    root = Path(registry_path).parent.parent
    if isinstance(registry, dict):
        for name in sorted(registry):
            config = registry.get(name)
            profile = None
            if isinstance(config, dict):
                profile = (config.get("test_profiles") or {}).get(
                    PROFILE_ID)
            detected = detect_project(root, name, config)
            projects[name] = {
                "registered": isinstance(config, dict),
                "profile_enabled": bool(
                    profile and profile.get("enabled")),
                "python_tests": detected["python_tests"],
                "test_count": detected["test_count"],
                "venv_ready": _venv_ready(root, detected["venv"]),
                "reason": detected["reason"],
            }
    return {
        "policy_enabled": bool(isinstance(policy, dict)
                               and policy.get("enabled") is True),
        "projects": projects,
        "escape_test": {
            "ok": bool(isinstance(marker, dict) and marker.get("ok")),
            "time": marker.get("time", "") if isinstance(marker, dict) else "",
            "checks": marker.get("checks", {}) if isinstance(marker, dict) else {},
        },
        "resources": info,
        "caps": {**caps,
                 "timeout_seconds": 300, "network": "none",
                 "max_concurrent_jobs": 1},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="moory-test-activation")
    parser.add_argument("--root", default=os.environ.get("MOORY_ROOT",
                                                         "/srv/moory"))
    parser.add_argument("--policy", default="/etc/moory/test-execution.json")
    parser.add_argument("--resources", default="",
                        help="allocation file (default: beside the policy)")
    parser.add_argument("--slice-dropin", default=SLICE_DROPIN)
    parser.add_argument("--marker",
                        default="/var/lib/moory-test-broker/escape-test.json")
    sub = parser.add_subparsers(dest="command", required=True)
    enable_parser = sub.add_parser("enable")
    enable_parser.add_argument(
        "--projects", default="",
        help="comma list (default: every detected Python project)")
    sub.add_parser("detect")
    sub.add_parser("provision")
    sub.add_parser("disable")
    sub.add_parser("status")
    sub.add_parser("resources")
    set_parser = sub.add_parser("set-resources")
    set_parser.add_argument("--cpu-cores", default="",
                            help="CPU allocation in cores, e.g. 0.5 "
                                 "(empty keeps the current value)")
    set_parser.add_argument("--memory-mb", default="",
                            help="RAM allocation in MB, e.g. 512 or 1GB "
                                 "(empty keeps the current value)")
    sub.add_parser("apply-resources")
    args = parser.parse_args(argv)
    registry_path = Path(args.root) / "config/projects.json"
    policy_path = Path(args.policy)
    resources_path = Path(args.resources) if args.resources else \
        default_resources_path(policy_path)
    slice_dropin = Path(args.slice_dropin) if args.slice_dropin else None
    try:
        if args.command == "enable":
            result = enable(
                registry_path, policy_path, Path(args.marker),
                projects=[item.strip() for item in args.projects.split(",")
                          if item.strip()] or None,
                resources_path=resources_path)
        elif args.command == "detect":
            result = {"detected": detect_projects(registry_path)}
        elif args.command == "provision":
            result = provision_projects(registry_path)
            for item in result["provisioned"]:
                print(f"  {item['project']}: {item['status']}"
                      + (f" ({item['detail']})" if item["detail"] else ""))
                for warning in item["warnings"]:
                    print(f"    warning: {warning}")
            return 0
        elif args.command == "disable":
            result = disable(registry_path, policy_path,
                             resources_path=resources_path)
        elif args.command == "resources":
            print(format_resources(resources_info(resources_path)))
            return 0
        elif args.command == "set-resources":
            if not args.cpu_cores and not args.memory_mb:
                parser.error("set-resources needs --cpu-cores and/or "
                             "--memory-mb")
            current = read_resources(resources_path)
            result = set_resources(
                registry_path, policy_path,
                parse_cpu_cores(args.cpu_cores) if args.cpu_cores
                else current["cpu_percent"],
                parse_memory_mb(args.memory_mb) if args.memory_mb
                else current["memory_mb"],
                resources_path=resources_path, slice_dropin=slice_dropin)
        elif args.command == "apply-resources":
            result = apply_resources(policy_path,
                                     resources_path=resources_path,
                                     slice_dropin=slice_dropin)
        else:
            result = status(registry_path, policy_path, Path(args.marker),
                            resources_path=resources_path)
    except (ActivationError, ProfileError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
