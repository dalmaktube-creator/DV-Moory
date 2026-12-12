"""Operator-defined test-execution profiles (phase 2b, PR-2B1).

A profile lives only in the server-side project registry
(``config/projects.json``, root-owned, read-only for the service user).
Repository content can never define or widen a profile: the agent later
sends only a profile id plus bounded selectors, and the root-owned
broker re-reads and re-validates this same schema before running
anything.  Nothing in this module executes code.

Defaults are safe: a project without ``test_profiles`` has no runnable
profile, and every profile defaults to ``enabled: false``.  Resource
requests above the hard caps for the small (2-core) server are rejected
at validation time, never silently clamped upward.
"""
from __future__ import annotations

import re
from typing import Any

# Hard caps for the 2-core server (owner decision, phase 2 proposal §7.6).
# A profile may ask for less, never more.
MAX_MEMORY_MB = 1024
MAX_CPU_PERCENT = 100          # one core
MAX_TIMEOUT_SECONDS = 300      # five minutes
MAX_TASKS = 256
MAX_OUTPUT_BYTES = 1_000_000
MAX_PROFILES_PER_PROJECT = 8
MAX_SELECTORS = 64
# One job at a time on the whole server; enforced by the broker queue.
MAX_CONCURRENT_JOBS = 1
MAX_QUEUED_JOBS = 4

_PROFILE_ID_RE = re.compile(r"[a-z][a-z0-9_-]{1,31}\Z")
# Selectors are repo-relative Python test files, e.g. tests/test_foo.py.
# No absolute paths, no ``..``, no shell/glob characters, no flags.
_SELECTOR_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*\.py\Z")
_ENV_KEY_RE = re.compile(r"[A-Z][A-Z0-9_]{0,63}\Z")
_REL_PATH_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*\Z")

_PROFILE_KEYS = {
    "enabled", "argv", "default_args", "timeout_seconds", "memory_mb",
    "cpu_percent", "tasks_max", "output_bytes", "network", "pythonpath",
    "env", "selector_kind",
}
# Environment keys a profile may set.  Anything secret-shaped or
# loader-shaped (LD_*, PYTHONSTARTUP, ...) is refused outright; the
# broker additionally starts from an empty, fixed environment.
_ENV_ALLOWLIST = {
    "LANG", "LC_ALL", "TZ", "PYTHONHASHSEED", "PYTHONDONTWRITEBYTECODE",
    "PYTHONNOUSERSITE", "PYTHONUTF8", "NO_COLOR", "TERM",
}
# argv[0] is either the broker-resolved interpreter placeholder or a
# fixed system binary.  Repository-relative executables are refused:
# the repo must not choose what runs it.
_ARGV0_ALLOWLIST = {"{python}", "/usr/bin/python3", "/usr/local/bin/python3"}
_SELECTOR_PLACEHOLDER = "{selectors}"


class ProfileError(ValueError):
    """A registry test profile is invalid; message is operator-facing."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_selector(selector: Any) -> str:
    """Return a normalized selector or raise ProfileError."""
    if not isinstance(selector, str) or not _SELECTOR_RE.fullmatch(selector):
        raise ProfileError(f"invalid test selector: {selector!r}")
    parts = selector.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ProfileError(f"invalid test selector: {selector!r}")
    name = parts[-1]
    if not (name.startswith("test_") or name.endswith("_test.py")):
        raise ProfileError(f"selector is not a test file: {selector!r}")
    if len(selector) > 200:
        raise ProfileError("test selector too long")
    return selector


def validate_selectors(selectors: Any) -> list[str]:
    if selectors is None:
        return []
    if not isinstance(selectors, list) or len(selectors) > MAX_SELECTORS:
        raise ProfileError(f"selectors must be a list of at most {MAX_SELECTORS}")
    result = [validate_selector(item) for item in selectors]
    if len(set(result)) != len(result):
        raise ProfileError("duplicate test selectors")
    return result


def selector_to_module(selector: str) -> str:
    """tests/test_foo.py -> tests.test_foo (namespace packages work)."""
    validate_selector(selector)
    return selector[:-3].replace("/", ".")


def _validate_argv(argv: Any, label: str) -> list[str]:
    if not isinstance(argv, list) or not argv or len(argv) > 32:
        raise ProfileError(f"{label} must be a non-empty list of at most 32 strings")
    result = []
    for item in argv:
        if not isinstance(item, str) or not item or len(item) > 200:
            raise ProfileError(f"{label} entries must be short non-empty strings")
        if any(char in item for char in "\x00\n\r"):
            raise ProfileError(f"{label} entries must not contain control characters")
        result.append(item)
    return result


def validate_profile(profile_id: Any, raw: Any) -> dict[str, Any]:
    """Validate one profile; return a normalized copy with defaults."""
    if not isinstance(profile_id, str) or not _PROFILE_ID_RE.fullmatch(profile_id):
        raise ProfileError(f"invalid test profile id: {profile_id!r}")
    if not isinstance(raw, dict):
        raise ProfileError(f"test profile {profile_id} must be an object")
    unknown = set(raw) - _PROFILE_KEYS
    if unknown:
        raise ProfileError(
            f"test profile {profile_id} has unknown keys: {sorted(unknown)}")
    enabled = raw.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ProfileError(f"test profile {profile_id}: enabled must be boolean")
    argv = _validate_argv(raw.get("argv"), f"test profile {profile_id} argv")
    if argv[0] not in _ARGV0_ALLOWLIST:
        raise ProfileError(
            f"test profile {profile_id}: argv[0] must be one of "
            f"{sorted(_ARGV0_ALLOWLIST)} (repository executables are refused)")
    if argv.count(_SELECTOR_PLACEHOLDER) > 1:
        raise ProfileError(f"test profile {profile_id}: at most one {{selectors}}")
    default_args = raw.get("default_args", [])
    if default_args:
        default_args = _validate_argv(
            default_args, f"test profile {profile_id} default_args")
        if _SELECTOR_PLACEHOLDER in default_args:
            raise ProfileError(
                f"test profile {profile_id}: default_args must not contain {{selectors}}")
    selector_kind = raw.get("selector_kind", "python-test-file")
    if selector_kind != "python-test-file":
        raise ProfileError(
            f"test profile {profile_id}: selector_kind must be python-test-file")
    if _SELECTOR_PLACEHOLDER not in argv and not default_args:
        raise ProfileError(
            f"test profile {profile_id}: argv needs {{selectors}} or default_args")
    network = raw.get("network", "none")
    if network != "none":
        raise ProfileError(
            f"test profile {profile_id}: network must be 'none' "
            "(provisioning with network is a separate, later decision)")
    limits = {}
    for key, default, cap in (
            ("timeout_seconds", 300, MAX_TIMEOUT_SECONDS),
            ("memory_mb", 1024, MAX_MEMORY_MB),
            ("cpu_percent", 100, MAX_CPU_PERCENT),
            ("tasks_max", 128, MAX_TASKS),
            ("output_bytes", 262_144, MAX_OUTPUT_BYTES)):
        value = raw.get(key, default)
        if not _is_int(value) or not 1 <= value <= cap:
            raise ProfileError(
                f"test profile {profile_id}: {key} must be an integer "
                f"between 1 and {cap}")
        limits[key] = value
    pythonpath = raw.get("pythonpath", [])
    if not isinstance(pythonpath, list) or len(pythonpath) > 8:
        raise ProfileError(f"test profile {profile_id}: pythonpath must be a short list")
    for entry in pythonpath:
        if entry != "." and (not isinstance(entry, str)
                             or not _REL_PATH_RE.fullmatch(entry)
                             or ".." in entry.split("/")):
            raise ProfileError(
                f"test profile {profile_id}: pythonpath entries must be "
                "repository-relative paths without '..'")
    env = raw.get("env", {})
    if not isinstance(env, dict) or len(env) > len(_ENV_ALLOWLIST):
        raise ProfileError(f"test profile {profile_id}: env must be a small object")
    for key, value in env.items():
        if key not in _ENV_ALLOWLIST or not _ENV_KEY_RE.fullmatch(str(key)):
            raise ProfileError(
                f"test profile {profile_id}: env key {key!r} is not allowlisted")
        if not isinstance(value, str) or len(value) > 100 or "\x00" in value:
            raise ProfileError(f"test profile {profile_id}: env values must be short strings")
    return {
        "enabled": enabled,
        "argv": argv,
        "default_args": list(default_args),
        "selector_kind": selector_kind,
        "network": network,
        "pythonpath": list(pythonpath),
        "env": dict(env),
        **limits,
    }


def validate_test_profiles(raw: Any) -> dict[str, dict[str, Any]]:
    """Validate a project's whole ``test_profiles`` registry value."""
    if raw is None:
        return {}
    if not isinstance(raw, dict) or len(raw) > MAX_PROFILES_PER_PROJECT:
        raise ProfileError(
            f"test_profiles must be an object with at most "
            f"{MAX_PROFILES_PER_PROJECT} profiles")
    return {profile_id: validate_profile(profile_id, profile)
            for profile_id, profile in raw.items()}


def profile_summary(profiles: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Agent-visible summary: ids, enabled flag and caps, never argv/env."""
    return {
        profile_id: {
            "enabled": bool(profile.get("enabled")),
            "timeout_seconds": profile.get("timeout_seconds"),
            "memory_mb": profile.get("memory_mb"),
            "cpu_percent": profile.get("cpu_percent"),
            "network": profile.get("network", "none"),
            "selector_kind": profile.get("selector_kind", "python-test-file"),
        }
        for profile_id, profile in sorted(profiles.items())
    }


def python_unit_profile(*, enabled: bool = False) -> dict[str, Any]:
    """The phase-2b starter profile (dv-moory / dv-lab), disabled by default.

    Selectors become unittest module names; with no selector the whole
    ``tests/`` tree is discovered.  Caps are the hard server caps.
    """
    return validate_profile("python-unit", {
        "enabled": enabled,
        "argv": ["{python}", "-m", "unittest", _SELECTOR_PLACEHOLDER],
        "default_args": ["discover", "-v", "-s", "tests", "-p", "test_*.py"],
        "timeout_seconds": MAX_TIMEOUT_SECONDS,
        "memory_mb": MAX_MEMORY_MB,
        "cpu_percent": MAX_CPU_PERCENT,
        "tasks_max": 128,
        "output_bytes": 262_144,
        "network": "none",
        "pythonpath": [".", "src"],
        "env": {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1"},
        "selector_kind": "python-test-file",
    })


def expand_argv(profile: dict[str, Any], selectors: list[str],
                python_executable: str) -> list[str]:
    """Expand a validated profile into the exact argv the broker runs.

    ``{python}`` becomes the broker-chosen interpreter and
    ``{selectors}`` becomes unittest module names, or the profile's
    fixed ``default_args`` when the agent selected nothing.  No shell
    is involved at any point.
    """
    selectors = validate_selectors(selectors)
    argv: list[str] = []
    for item in profile["argv"]:
        if item == "{python}":
            argv.append(python_executable)
        elif item == _SELECTOR_PLACEHOLDER:
            if selectors:
                # Verbose output is what the unittest result parser reads.
                argv.append("-v")
                argv.extend(selector_to_module(item) for item in selectors)
            else:
                argv.extend(profile.get("default_args") or [])
        else:
            argv.append(item)
    if not argv or argv[0] != python_executable and profile["argv"][0] == "{python}":
        raise ProfileError("expanded argv lost its interpreter")
    return argv
