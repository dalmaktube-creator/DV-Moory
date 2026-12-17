"""Unified agent identity for Moory: per-agent tokens, scopes, audit identity.

Every authentication method (static per-agent token, legacy shared token,
and later OAuth) resolves to one Identity record. Tokens are stored only
as SHA-256 hashes in a JSON registry under the Moory config directory.
"""
from __future__ import annotations

import argparse
import contextlib
import contextvars
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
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


class StoreCorruptError(RuntimeError):
    """A store file exists but cannot be trusted.

    Raised instead of silently treating the store as empty: the old
    behaviour let the next save cement an empty registry over every
    token/client, disconnecting everyone with no trace of why.  The
    corrupt file is left untouched for the operator to inspect.
    """


@contextlib.contextmanager
def interprocess_lock(path: Path, local: threading.local):
    """Exclusive flock around load->mutate->save, re-entrant per thread.

    The server process and the operator CLI (root, via the menu) both
    write these stores; a threading.Lock alone let them interleave
    and lose each other's records.  flock is per open-file-description,
    so a nested acquire in the same thread would self-deadlock: depth
    is tracked thread-locally and only the outermost level flocks.
    The lock file is handed to the state directory's owner when root
    creates it, so the service user can always open it afterwards.
    """
    if getattr(local, "depth", 0):
        local.depth += 1
        try:
            yield
        finally:
            local.depth -= 1
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(path.name + ".lock")
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
                 0o660)
    try:
        try:
            os.fchmod(fd, 0o660)
        except OSError:
            pass
        if os.geteuid() == 0:
            try:
                owner = path.parent.stat()
                os.fchown(fd, owner.st_uid, owner.st_gid)
            except OSError:
                pass
        fcntl.flock(fd, fcntl.LOCK_EX)
        local.depth = 1
        try:
            yield
        finally:
            local.depth = 0
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def load_store_json(path: Path) -> Any:
    """Parsed JSON, None when the file does not exist yet.

    Anything else unreadable or unparseable is StoreCorruptError:
    never an excuse to start from an empty store.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as error:
        raise StoreCorruptError(
            f"Moory store {path} is unreadable ({error}); "
            "refusing to treat it as empty") from error
    try:
        return json.loads(text)
    except ValueError as error:
        raise StoreCorruptError(
            f"Moory store {path} is corrupt ({error}); it was left "
            "untouched. Inspect or restore it, then retry.") from error


def atomic_write_store(path: Path, text: str) -> None:
    """Unique tmp file + fsync + replace; ownership is preserved.

    A fixed ``.tmp`` name let two processes write the same temp file
    and replace each other's half-written store.  When root (the CLI)
    replaces a service-owned file, the new file keeps the service
    owner instead of becoming root:root 600 that the server cannot
    read; a first file created by root is handed to the directory
    owner for the same reason.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                    prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        try:
            owner = path.stat()
        except OSError:
            owner = path.parent.stat() if os.geteuid() == 0 else None
        if owner is not None:
            try:
                os.chown(tmp, owner.st_uid, owner.st_gid)
            except OSError:
                pass
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    try:
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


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
    """JSON registry of identities; re-read when the file changes.

    Every mutation is load->mutate->save under an inter-process flock
    (the menu CLI runs as root beside the live server), and a corrupt
    file raises StoreCorruptError instead of reading as empty.
    """

    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.RLock()
        self._local = threading.local()
        self._cache: list[dict[str, Any]] = []
        self._cache_key: tuple[int, int, int] | None = None
        self._last_used_written: dict[str, float] = {}

    @contextlib.contextmanager
    def _locked(self):
        with self._lock, interprocess_lock(self.path, self._local):
            yield

    def _read_fresh(self) -> list[dict[str, Any]]:
        raw = load_store_json(self.path)
        if raw is None:
            return []
        records = raw.get("identities") if isinstance(raw, dict) else None
        if not isinstance(records, list) or \
                not all(isinstance(r, dict) for r in records):
            raise StoreCorruptError(
                f"Moory store {self.path} has an unexpected shape; "
                "it was left untouched. Inspect or restore it, then retry.")
        return records

    def _load(self) -> list[dict[str, Any]]:
        try:
            stat = self.path.stat()
            key: tuple[int, int, int] | None = \
                (stat.st_ino, stat.st_mtime_ns, stat.st_size)
        except OSError:
            key = None
        with self._lock:
            if key is not None and key == self._cache_key:
                return list(self._cache)
            records = self._read_fresh()
            self._cache = records
            self._cache_key = key
            return list(records)

    def _save_locked(self, records: list[dict[str, Any]]) -> None:
        atomic_write_store(
            self.path, json.dumps({"identities": records}, indent=1))
        self._cache = list(records)
        try:
            stat = self.path.stat()
            self._cache_key = (stat.st_ino, stat.st_mtime_ns, stat.st_size)
        except OSError:
            self._cache_key = None

    def _save(self, records: list[dict[str, Any]]) -> None:
        with self._locked():
            self._save_locked(records)

    def _mutate(self, fn):
        """fn(records) -> (result, changed); saved only when changed."""
        with self._locked():
            records = self._read_fresh()
            result, changed = fn(records)
            if changed:
                self._save_locked(records)
            return result

    def records(self) -> list[dict[str, Any]]:
        return self._load()

    def _new_record(self, agent_id: str, *, scopes: list[str],
                    projects: list[str], tool_profile: str,
                    read_only: bool, display_name: str,
                    expires_days: int,
                    auth_method: str) -> tuple[dict[str, Any], str]:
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
        return record, token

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
        record, token = self._new_record(
            agent_id, scopes=scopes, projects=projects,
            tool_profile=tool_profile, read_only=read_only,
            display_name=display_name, expires_days=expires_days,
            auth_method=auth_method)

        def add(records):
            records.append(record)
            return record, True
        return self._mutate(add), token

    def revoke(self, token_id: str) -> bool:
        def drop(records):
            changed = False
            for record in records:
                if record.get("token_id") == token_id and not record.get("revoked_at"):
                    record["revoked_at"] = _now().isoformat()
                    changed = True
            return changed, changed
        return self._mutate(drop)

    def rotate(self, token_id: str, overlap_days: int = 7) -> tuple[dict[str, Any], str] | None:
        """Issue a replacement token; the old one expires after the overlap.

        One locked mutation: the old two-save version could lose a
        concurrent create/revoke between shortening the old token and
        appending its replacement.
        """
        outcome: dict[str, Any] = {}

        def swap(records):
            old = next((r for r in records if r.get("token_id") == token_id
                        and not r.get("revoked_at")), None)
            if old is None:
                return None, False
            overlap_end = (_now() + timedelta(days=max(0, overlap_days))).isoformat()
            existing = _parse_time(str(old.get("expires_at", "")))
            if existing is None or existing > _parse_time(overlap_end):
                old["expires_at"] = overlap_end
            days = max(1, (existing - _now()).days) if existing else 365
            record, token = self._new_record(
                str(old["agent_id"]),
                scopes=list(old.get("scopes", ["moory:read"])),
                projects=list(old.get("projects", ["*"])),
                tool_profile=str(old.get("tool_profile", "all")),
                read_only=bool(old.get("read_only")),
                display_name=str(old.get("display_name", "")),
                expires_days=days,
                auth_method=str(old.get("auth_method", "static_token")))
            records.append(record)
            outcome["token"] = token
            return record, True
        record = self._mutate(swap)
        return (record, outcome["token"]) if record is not None else None

    def authenticate(self, token: str) -> Identity | None:
        match = _TOKEN_RE.fullmatch(token or "")
        if not match:
            return None
        digest = token_hash(token)
        try:
            records = self._load()
        except StoreCorruptError as error:
            # Loud, not silent, but one corrupt registry must not also
            # take down the legacy-token path in authenticate_token.
            print(f"moory: {error}", file=sys.stderr)
            return None
        for record in records:
            if record.get("token_id") != match.group(1):
                continue
            if not hmac.compare_digest(str(record.get("token_hash", "")), digest):
                return None
            if record.get("revoked_at"):
                return None
            raw_expires = str(record.get("expires_at", ""))
            expires = _parse_time(raw_expires)
            if raw_expires and expires is None:
                return None  # corrupt expiry must fail closed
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

        def stamp(records):
            changed = False
            for record in records:
                if record.get("token_id") == token_id:
                    record["last_used_at"] = _now().isoformat()
                    changed = True
            return None, changed
        try:
            self._mutate(stamp)
        except (OSError, StoreCorruptError) as error:
            print(f"moory: could not record token use: {error}",
                  file=sys.stderr)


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
    try:
        return _run_cli(store, args)
    except StoreCorruptError as error:
        print(str(error), file=sys.stderr)
        return 1


def _run_cli(store: IdentityStore, args: argparse.Namespace) -> int:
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
