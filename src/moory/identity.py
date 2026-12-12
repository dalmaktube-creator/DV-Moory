"""Unified agent identity for Moory: per-agent tokens, scopes, audit identity.

Every authentication method (static per-agent token, legacy shared token,
and later OAuth) resolves to one Identity record. Tokens are stored only
as SHA-256 hashes in a JSON registry under the Moory config directory.
"""
from __future__ import annotations

import argparse
import contextvars
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

# moory:execute (phase 2b) is deliberately separate from write/admin:
# running repository code is an explicit operator grant per identity.
SCOPES = ("moory:read", "moory:write", "moory:admin", "moory:execute")
EXECUTE_SCOPE = "moory:execute"
PROFILES = ("core", "research", "github", "all")
_AGENT_RE = re.compile(r"[a-z][a-z0-9_-]{1,31}\Z")
_TOKEN_RE = re.compile(r"moory_([a-z0-9]{8})_([A-Za-z0-9_-]{32,})\Z")


@dataclass
class Identity:
    agent_id: str
    display_name: str = ""
    auth_method: str = "static_token"
    scopes: list[str] = field(default_factory=lambda: ["moory:read"])
    projects: list[str] = field(default_factory=lambda: ["*"])
    tool_profile: str = "all"
    read_only: bool = False
    token_id: str = ""
    client_id: str = ""
    ip: str = ""
    expires_at: str = ""
    revoked_at: str = ""

    def has_scope(self, scope: str) -> bool:
        if scope == EXECUTE_SCOPE:
            # Execute is never implied: not by admin, not by write, and
            # never for a read-only identity.  The legacy shared token
            # (admin) and OAuth read-only clients therefore cannot run
            # code; only an identity explicitly granted moory:execute can.
            return EXECUTE_SCOPE in self.scopes and not self.read_only
        if scope in self.scopes or "moory:admin" in self.scopes:
            return True
        return scope == "moory:read" and "moory:write" in self.scopes

    def project_allowed(self, project: str) -> bool:
        return "*" in self.projects or project in self.projects

    def public(self) -> dict[str, Any]:
        return {"agent_id": self.agent_id, "display_name": self.display_name,
                "auth_method": self.auth_method, "scopes": list(self.scopes),
                "projects": list(self.projects), "tool_profile": self.tool_profile,
                "read_only": self.read_only, "token_id": self.token_id,
                "client_id": self.client_id}


CURRENT_IDENTITY: contextvars.ContextVar[Identity | None] = contextvars.ContextVar(
    "moory_identity", default=None)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: str) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class IdentityStore:
    """JSON registry of identities; re-read when the file changes."""

    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self._cache: list[dict[str, Any]] = []
        self._mtime: float = -1.0
        self._last_used_written: dict[str, float] = {}

    def _load(self) -> list[dict[str, Any]]:
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            return []
        with self._lock:
            if mtime != self._mtime:
                try:
                    raw = json.loads(self.path.read_text(encoding="utf-8"))
                    records = raw.get("identities", []) if isinstance(raw, dict) else []
                    self._cache = [r for r in records if isinstance(r, dict)][:500]
                except (OSError, ValueError):
                    self._cache = []
                self._mtime = mtime
            return list(self._cache)

    def _save(self, records: list[dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"identities": records}, indent=1), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)
        with self._lock:
            self._cache = list(records)
            try:
                self._mtime = self.path.stat().st_mtime
            except OSError:
                self._mtime = -1.0

    def records(self) -> list[dict[str, Any]]:
        return self._load()

    def create(self, agent_id: str, *, scopes: list[str], projects: list[str],
               tool_profile: str = "all", read_only: bool = False,
               display_name: str = "", expires_days: int = 365,
               auth_method: str = "static_token") -> tuple[dict[str, Any], str]:
        if not _AGENT_RE.fullmatch(agent_id):
            raise ValueError("agent_id must match [a-z][a-z0-9_-]{1,31}")
        bad = [s for s in scopes if s not in SCOPES]
        if bad or not scopes:
            raise ValueError(f"scopes must be a non-empty subset of {SCOPES}")
        if tool_profile not in PROFILES:
            raise ValueError(f"tool_profile must be one of {PROFILES}")
        token_id = secrets.token_hex(4)
        token = f"moory_{token_id}_{secrets.token_urlsafe(32)}"
        record = {
            "agent_id": agent_id, "display_name": display_name or agent_id,
            "auth_method": auth_method, "scopes": list(scopes),
            "projects": list(projects) or ["*"], "tool_profile": tool_profile,
            "read_only": bool(read_only), "token_id": token_id,
            "token_hash": token_hash(token),
            "created_at": _now().isoformat(),
            "expires_at": (_now() + timedelta(days=expires_days)).isoformat() if expires_days else "",
            "revoked_at": "", "last_used_at": "",
        }
        records = self._load()
        records.append(record)
        self._save(records)
        return record, token

    def revoke(self, token_id: str) -> bool:
        records = self._load()
        changed = False
        for record in records:
            if record.get("token_id") == token_id and not record.get("revoked_at"):
                record["revoked_at"] = _now().isoformat()
                changed = True
        if changed:
            self._save(records)
        return changed

    def rotate(self, token_id: str, overlap_days: int = 7) -> tuple[dict[str, Any], str] | None:
        """Issue a replacement token; the old one expires after the overlap."""
        records = self._load()
        old = next((r for r in records if r.get("token_id") == token_id
                    and not r.get("revoked_at")), None)
        if old is None:
            return None
        overlap_end = (_now() + timedelta(days=max(0, overlap_days))).isoformat()
        existing = _parse_time(str(old.get("expires_at", "")))
        if existing is None or existing > _parse_time(overlap_end):
            old["expires_at"] = overlap_end
        self._save(records)
        days = 365
        if existing:
            days = max(1, (existing - _now()).days)
        return self.create(
            str(old["agent_id"]), scopes=list(old.get("scopes", ["moory:read"])),
            projects=list(old.get("projects", ["*"])),
            tool_profile=str(old.get("tool_profile", "all")),
            read_only=bool(old.get("read_only")), display_name=str(old.get("display_name", "")),
            expires_days=days, auth_method=str(old.get("auth_method", "static_token")))

    def authenticate(self, token: str) -> Identity | None:
        match = _TOKEN_RE.fullmatch(token or "")
        if not match:
            return None
        digest = token_hash(token)
        for record in self._load():
            if record.get("token_id") != match.group(1):
                continue
            if not hmac.compare_digest(str(record.get("token_hash", "")), digest):
                return None
            if record.get("revoked_at"):
                return None
            expires = _parse_time(str(record.get("expires_at", "")))
            if expires and expires <= _now():
                return None
            self._touch(str(record["token_id"]))
            return Identity(
                agent_id=str(record.get("agent_id", "")), display_name=str(record.get("display_name", "")),
                auth_method=str(record.get("auth_method", "static_token")),
                scopes=list(record.get("scopes", [])), projects=list(record.get("projects", ["*"])),
                tool_profile=str(record.get("tool_profile", "all")),
                read_only=bool(record.get("read_only")), token_id=str(record.get("token_id", "")),
                expires_at=str(record.get("expires_at", "")))
        return None

    def _touch(self, token_id: str) -> None:
        now = time.monotonic()
        if now - self._last_used_written.get(token_id, 0) < 300:
            return
        self._last_used_written[token_id] = now
        try:
            records = self._load()
            for record in records:
                if record.get("token_id") == token_id:
                    record["last_used_at"] = _now().isoformat()
            self._save(records)
        except OSError:
            pass


def legacy_token() -> str:
    """The pre-identity shared token, during migration only."""
    if os.environ.get("MOORY_LEGACY_TOKEN_DISABLED", "").strip() in {"1", "true"}:
        return ""
    token = os.environ.get("MOORY_LEGACY_TOKEN", "").strip()
    if token:
        return token
    # The unit loads /etc/moory/caddy.env as an EnvironmentFile, so the
    # pre-auth shared token arrives as MOORY_TOKEN even though the file
    # itself is root-only and unreadable by the service user.
    token = os.environ.get("MOORY_TOKEN", "").strip()
    if token:
        return token
    path = Path(os.environ.get("MOORY_LEGACY_TOKEN_FILE", "/etc/moory/caddy.env"))
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("MOORY_TOKEN="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return ""


def legacy_identity() -> Identity:
    # No moory:execute here, and has_scope never implies it from admin:
    # the legacy shared token must not become a code-execution key.
    return Identity(agent_id="legacy", display_name="Legacy shared token",
                    auth_method="legacy_token",
                    scopes=["moory:read", "moory:write", "moory:admin"],
                    projects=["*"], tool_profile="all", token_id="legacy")


def authenticate_token(store: IdentityStore, token: str) -> Identity | None:
    identity = store.authenticate(token)
    if identity is not None:
        return identity
    legacy = legacy_token()
    if legacy and token and hmac.compare_digest(token, legacy):
        return legacy_identity()
    return None


def main(argv: list[str] | None = None) -> int:
    root = Path(os.environ.get("MOORY_ROOT", "/srv/moory"))
    parser = argparse.ArgumentParser(prog="moory-token", description="Manage Moory per-agent tokens (local operator CLI).")
    parser.add_argument("--store", default=str(root / "state/identities.json"))
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create")
    create.add_argument("agent_id")
    create.add_argument("--scopes", default="moory:read,moory:write")
    create.add_argument("--projects", default="*")
    create.add_argument("--profile", default="all", choices=PROFILES)
    create.add_argument("--read-only", action="store_true")
    create.add_argument("--expires-days", type=int, default=365)
    create.add_argument("--display-name", default="")
    sub.add_parser("list")
    revoke = sub.add_parser("revoke")
    revoke.add_argument("token_id")
    rotate = sub.add_parser("rotate")
    rotate.add_argument("token_id")
    rotate.add_argument("--overlap-days", type=int, default=7)
    args = parser.parse_args(argv)
    store = IdentityStore(Path(args.store))
    if args.command == "create":
        record, token = store.create(
            args.agent_id, scopes=[s.strip() for s in args.scopes.split(",") if s.strip()],
            projects=[p.strip() for p in args.projects.split(",") if p.strip()],
            tool_profile=args.profile, read_only=args.read_only,
            display_name=args.display_name, expires_days=args.expires_days)
        print(f"agent={record['agent_id']} token_id={record['token_id']} expires={record['expires_at']}")
        print(token)
        print("Store this token now; only its hash is kept.", file=sys.stderr)
    elif args.command == "list":
        for record in store.records():
            state = "revoked" if record.get("revoked_at") else "active"
            print(f"{record.get('token_id')} agent={record.get('agent_id')} {state} "
                  f"scopes={','.join(record.get('scopes', []))} projects={','.join(record.get('projects', []))} "
                  f"profile={record.get('tool_profile')} expires={record.get('expires_at') or '-'} "
                  f"last_used={record.get('last_used_at') or '-'}")
    elif args.command == "revoke":
        print("revoked" if store.revoke(args.token_id) else "not found or already revoked")
        return 0 if store.records() else 1
    elif args.command == "rotate":
        result = store.rotate(args.token_id, overlap_days=args.overlap_days)
        if result is None:
            print("token not found or revoked", file=sys.stderr)
            return 1
        record, token = result
        print(f"agent={record['agent_id']} token_id={record['token_id']} expires={record['expires_at']}")
        print(token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
