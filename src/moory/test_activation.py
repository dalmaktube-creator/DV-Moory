"""Operator activation for sandboxed test execution (phase 2b, PR-2B4).

Installed root-owned beside the broker.  Enabling is deliberately
narrow: only ``dv-moory`` and ``dv-lab`` may receive the ``python-unit``
profile in this phase, only after a fresh passing escape self-test on
the same server, and the hard caps from ``test_profiles`` always apply
(1GB RAM, 1 CPU core, 5-minute timeout, no network, one job at a
time).  This module only edits the registry/policy files atomically;
the ``moory test-execution`` CLI orchestrates self-test, systemd and
health checks around it.  Nothing here runs on install or update.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from test_profiles import python_unit_profile, validate_test_profiles
except ImportError:
    from moory.test_profiles import python_unit_profile, validate_test_profiles

ALLOWED_PROJECTS = ("dv-moory", "dv-lab")
PROFILE_ID = "python-unit"
MARKER_MAX_AGE = timedelta(days=30)


class ActivationError(RuntimeError):
    pass


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _write_json_atomic(path: Path, payload: Any, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n",
                   encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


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


def enable(registry_path: Path, policy_path: Path, marker_path: Path,
           projects: list[str] | None = None,
           now: datetime | None = None) -> dict[str, Any]:
    """Enable python-unit for the allowed projects; returns a summary."""
    projects = list(projects or ALLOWED_PROJECTS)
    unknown = [name for name in projects if name not in ALLOWED_PROJECTS]
    if unknown or not projects:
        raise ActivationError(
            f"only {', '.join(ALLOWED_PROJECTS)} may enable test "
            f"execution in this phase (refused: {unknown or 'none'})")
    check_escape_marker(marker_path, now=now)
    registry = _read_json(registry_path, None)
    if not isinstance(registry, dict):
        raise ActivationError("project registry cannot be read")
    missing = [name for name in projects if name not in registry]
    if missing:
        raise ActivationError(f"projects not registered: {missing}")
    for name in projects:
        config = dict(registry[name])
        profiles = dict(config.get("test_profiles") or {})
        profiles[PROFILE_ID] = python_unit_profile(enabled=True)
        # Validate the whole set before writing anything.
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
    return {"enabled": True, "projects": projects, "profile": PROFILE_ID,
            "caps": {"memory_mb": 1024, "cpu_percent": 100,
                     "timeout_seconds": 300, "network": "none",
                     "max_concurrent_jobs": 1}}


def disable(registry_path: Path, policy_path: Path) -> dict[str, Any]:
    """Disable policy and the python-unit profile everywhere it was set."""
    registry = _read_json(registry_path, {})
    changed = []
    if isinstance(registry, dict):
        for name in ALLOWED_PROJECTS:
            config = registry.get(name)
            if isinstance(config, dict) and isinstance(
                    config.get("test_profiles"), dict) \
                    and PROFILE_ID in config["test_profiles"]:
                profiles = dict(config["test_profiles"])
                profiles[PROFILE_ID] = python_unit_profile(enabled=False)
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
           marker_path: Path) -> dict[str, Any]:
    registry = _read_json(registry_path, {})
    policy = _read_json(policy_path, {})
    marker = _read_json(marker_path, None)
    projects = {}
    for name in ALLOWED_PROJECTS:
        config = registry.get(name) if isinstance(registry, dict) else None
        profile = None
        if isinstance(config, dict):
            profile = (config.get("test_profiles") or {}).get(PROFILE_ID)
        projects[name] = {
            "registered": isinstance(config, dict),
            "profile_enabled": bool(profile and profile.get("enabled")),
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
        "caps": {"memory_mb": 1024, "cpu_percent": 100,
                 "timeout_seconds": 300, "network": "none",
                 "max_concurrent_jobs": 1},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="moory-test-activation")
    parser.add_argument("--root", default=os.environ.get("MOORY_ROOT",
                                                         "/srv/moory"))
    parser.add_argument("--policy", default="/etc/moory/test-execution.json")
    parser.add_argument("--marker",
                        default="/var/lib/moory-test-broker/escape-test.json")
    sub = parser.add_subparsers(dest="command", required=True)
    enable_parser = sub.add_parser("enable")
    enable_parser.add_argument("--projects", default=",".join(ALLOWED_PROJECTS))
    sub.add_parser("disable")
    sub.add_parser("status")
    args = parser.parse_args(argv)
    registry_path = Path(args.root) / "config/projects.json"
    try:
        if args.command == "enable":
            result = enable(
                registry_path, Path(args.policy), Path(args.marker),
                projects=[item.strip() for item in args.projects.split(",")
                          if item.strip()])
        elif args.command == "disable":
            result = disable(registry_path, Path(args.policy))
        else:
            result = status(registry_path, Path(args.policy), Path(args.marker))
    except ActivationError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
