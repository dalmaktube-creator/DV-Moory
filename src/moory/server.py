from __future__ import annotations

import ast
import asyncio
import base64
import binascii
import bisect
import codecs
import contextlib
import contextvars
import signal
import sys
from collections import OrderedDict, deque
import importlib.metadata
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 (Ubuntu 22.04)
    import tomli as tomllib
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import jwt
try:
    import anyio.from_thread as _anyio_from_thread
except ImportError:  # anyio ships with the mcp dependency
    _anyio_from_thread = None  # type: ignore[assignment]
from mcp.server import MCPServer

# identity/oauth are required siblings; test_profiles is optional at
# import time (execution stays disabled without it), so an old-updater
# layout whose source checkout predates it must still start.
_SIBLING_MODULES = ("identity.py", "oauth.py")


def _auth_modules_present(directory: Path) -> bool:
    return all((directory / name).is_file() and not (directory / name).is_symlink()
               for name in _SIBLING_MODULES)


def _trusted_source_dir(directory: Path) -> bool:
    """A fallback module directory must be operator-owned, not writable
    by unrelated users: root-owned on a server, owned by the test user
    in a checkout. Symlinks are refused."""
    try:
        if directory.is_symlink() or not directory.is_dir():
            return False
        euid = os.geteuid() if hasattr(os, "geteuid") else None
        egid = os.getegid() if hasattr(os, "getegid") else None
        for path in (directory, *(directory / name for name in _SIBLING_MODULES)):
            info = path.lstat()
            if path.is_symlink():
                return False
            if euid is not None and info.st_uid not in (0, euid):
                return False
            if info.st_mode & 0o002:  # world-writable
                return False
            if info.st_mode & 0o020 and egid is not None and info.st_gid not in (0, egid):
                return False
        return _auth_modules_present(directory)
    except OSError:
        return False


# Upgrades from a pre-auth install run the OLD updater, which copies only
# server.py into the app directory -- identity.py/oauth.py never arrive
# beside it, but the old updater does pull the full source checkout.
# Load the auth modules from that checkout when they are missing here.
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
if not _auth_modules_present(_HERE) or not all(
        (_HERE / name).is_file()
        for name in ("test_profiles.py", "test_runner.py")):
    for _candidate in (os.environ.get("MOORY_SOURCE_DIR", ""),
                       "/opt/moory/src/moory"):
        if _candidate and _trusted_source_dir(Path(_candidate)):
            sys.path.insert(0, _candidate)
            break
try:
    from identity import (CURRENT_IDENTITY, Identity, IdentityStore,
                          authenticate_token)
    from oauth import OAuthHandler, OAuthStore, public_base
except ImportError:  # package import (tests, tooling)
    from moory.identity import (CURRENT_IDENTITY, Identity, IdentityStore,
                                authenticate_token)
    from moory.oauth import OAuthHandler, OAuthStore, public_base
try:
    from test_profiles import (ProfileError, profile_summary,
                               validate_test_profiles)
except ImportError:
    try:
        from moory.test_profiles import (ProfileError, profile_summary,
                                         validate_test_profiles)
    except ImportError:
        # Old-updater layout with no source checkout either: execution
        # profiles are unavailable (disabled), never half-validated.
        class ProfileError(ValueError):
            pass

        def validate_test_profiles(raw):  # type: ignore[no-redef]
            if raw:
                raise ProfileError(
                    "test_profiles present but test_profiles.py is missing; "
                    "update Moory before enabling test execution")
            return {}

        def profile_summary(profiles):  # type: ignore[no-redef]
            return {}

try:
    from test_runner import BrokerClient, RunnerError, format_job, stage_snapshot
    from test_profiles import validate_selectors as _validate_selectors
except ImportError:
    try:
        from moory.test_runner import (BrokerClient, RunnerError, format_job,
                                       stage_snapshot)
        from moory.test_profiles import validate_selectors as _validate_selectors
    except ImportError:
        BrokerClient = None  # type: ignore[assignment]
        format_job = None  # type: ignore[assignment]
        stage_snapshot = None  # type: ignore[assignment]

        class RunnerError(RuntimeError):  # type: ignore[no-redef]
            def __init__(self, code: str, message: str):
                super().__init__(message)
                self.code = code

        def _validate_selectors(selectors):  # type: ignore[no-redef]
            raise RunnerError("execution_unavailable",
                              "test execution modules are missing")
from mcp.types import CallToolResult, TextContent, ToolAnnotations

ProjectName = str

ROOT = Path(os.environ.get("MOORY_ROOT", "/srv/moory")).resolve()
PORT_TEXT = os.environ.get("MOORY_PORT", "8787")
if not PORT_TEXT.isdigit() or not 1024 <= int(PORT_TEXT) <= 65535:
    raise ValueError("MOORY_PORT must be between 1024 and 65535")
PORT = int(PORT_TEXT)
REPOS_ROOT = (ROOT / "repos").resolve()
PROJECTS_FILE = ROOT / "config/projects.json"


def load_projects() -> dict[str, dict[str, Any]]:
    if not PROJECTS_FILE.is_file():
        return {}
    raw = json.loads(PROJECTS_FILE.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or len(raw) > 50:
        raise ValueError("Invalid projects registry")
    projects: dict[str, dict[str, Any]] = {}
    for name, config in raw.items():
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", name):
            raise ValueError("Invalid project name in registry")
        if not isinstance(config, dict):
            raise ValueError("Invalid project configuration")
        repo = str(config.get("repo", ""))
        branch = str(config.get("branch", ""))
        path = Path(str(config.get("path", ""))).resolve()
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise ValueError("Invalid GitHub repository in registry")
        if not re.fullmatch(r"[A-Za-z0-9._/-]+", branch) or ".." in branch:
            raise ValueError("Invalid branch in registry")
        raw_write_branches = config.get("write_branches", [])
        if isinstance(raw_write_branches, str):
            raw_write_branches = [raw_write_branches]
        if not isinstance(raw_write_branches, list) or len(raw_write_branches) > 20:
            raise ValueError("Invalid write branches in registry")
        write_branches = [branch]
        for pattern in raw_write_branches:
            pattern = str(pattern)
            if not re.fullmatch(r"[A-Za-z0-9._/*-]{1,120}", pattern) or ".." in pattern:
                raise ValueError("Invalid write branch pattern in registry")
            if pattern not in write_branches:
                write_branches.append(pattern)
        if path == REPOS_ROOT or REPOS_ROOT not in path.parents:
            raise ValueError("Project path must be under the Moory repositories directory")
        # Operator-defined test-execution allowlist (phase 2b).  Absent
        # means no runnable profile; invalid means the registry is
        # rejected loudly instead of silently widening or dropping it.
        try:
            test_profiles = validate_test_profiles(config.get("test_profiles"))
        except ProfileError as error:
            raise ValueError(f"Invalid test_profiles for {name}: {error}") from error
        projects[name] = {"repo": repo, "branch": branch, "write_branches": write_branches,
                          "path": path, "test_profiles": test_profiles}
    return projects


PROJECTS = load_projects()
IDENTITY_STORE = IdentityStore(ROOT / "state/identities.json")
OAUTH_STORE = OAuthStore(ROOT / "state/oauth.json")
AUDIT_LOG = ROOT / "logs/audit.jsonl"
PATCH_TMP_DIR = ROOT / "logs"
GITHUB_AUTH_CONFIG = ROOT / "config/github-auth.env"
_PROJECT_LOCKS: dict[str, Any] = {}
_PROJECT_LOCKS_GUARD = threading.Lock()
AUDIT_LOCK = threading.Lock()


@contextlib.contextmanager
def project_lock(project: str):
    """Per-project FIFO write lock; unknown projects get a no-op.

    Bodies re-validate the project. While queued, the call parks
    its admission slots (see _parked_admission) so waiters never
    starve running work or other projects; slots resume in FIFO
    order once the lock is held. Reentrant for the owner thread,
    which neither parks nor queues behind itself.
    """
    if project not in PROJECTS:
        yield
        return
    with _PROJECT_LOCKS_GUARD:
        lock = _PROJECT_LOCKS.get(project)
        if lock is None:
            lock = _PROJECT_LOCKS[project] = _FairLock(reentrant=True)
    if lock.owned_by_current():
        lock.acquire()
        try:
            yield
        finally:
            lock.release()
        return
    with _parked_admission():
        lock.acquire()
    try:
        yield
    finally:
        lock.release()


def _err(error_code: str, error: str, *, retryable: bool = False, stage: str = "input", **extra: Any) -> dict:
    """Structured error; legacy ``error`` text is preserved verbatim."""
    return {"ok": False, "error": error, "error_code": error_code,
            "retryable": retryable, "stage": stage, **extra}


class MooryError(RuntimeError):
    """Legacy message via str(), plus machine-readable code/status/retry hints."""

    def __init__(self, error_code: str, error: str, *, retryable: bool = False,
                 stage: str = "github", status: int | None = None,
                 retry_after_seconds: int | None = None):
        super().__init__(error)
        self.error_code = error_code
        self.retryable = retryable
        self.stage = stage
        self.status = status
        self.retry_after_seconds = retry_after_seconds

    def as_dict(self) -> dict:
        extra: dict[str, Any] = {}
        if self.status is not None:
            extra["status"] = self.status
        if self.retry_after_seconds is not None:
            extra["retry_after_seconds"] = self.retry_after_seconds
        return _err(self.error_code, str(self), retryable=self.retryable, stage=self.stage, **extra)

TOKEN_LOCK = threading.Lock()
CONTEXT_CACHE_LOCK = threading.Lock()
GH_TOKEN_CACHE: dict[str, Any] = {"token": "", "expires_epoch": 0, "expires_at": "", "permissions": {}, "repository_selection": "", "auth_mode": ""}
CONTEXT_CACHE: dict[tuple[str, str, str], dict[str, Any]] = {}
MAX_CONTEXT_CACHE_ENTRIES = 64
DETAIL_LEVELS = ("summary", "evidence", "full")
MAX_PATCH_BYTES = 500_000

SENSITIVE_SUFFIXES = {
    ".key", ".pem", ".p12", ".pfx", ".jks", ".keystore",
}
SENSITIVE_NAMES = {
    ".env", ".ssh", ".npmrc", ".pypirc", "auth.json",
    "credentials", "credentials.json", "google-services.json",
    "id_rsa", "id_ed25519", "secrets", "service-account.json",
}
SECRET_PATTERN = (
    r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----"
    r"|(?:MOORY_TOKEN|GITHUB_TOKEN)\s*=\s*[\"']?[A-Za-z0-9_./+=:-]{20,}"
    r"|github_" r"pat_[A-Za-z0-9_]{20,}"
    r"|gh[pousr]_" r"[A-Za-z0-9]{20,}"
    r"|AKIA[0-9A-Z]{16,}"
    r"|AIza[0-9A-Za-z_-]{35,}"
    r"|xox[baprs]-[A-Za-z0-9-]{20,}"
    r"|sk_(?:live|test)_[A-Za-z0-9]{20,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|pypi-[A-Za-z0-9_-]{40,}"
    r"|npm_[A-Za-z0-9]{36,}"
    # Bounded lengths: the unbounded form backtracks
    # catastrophically on long words/URLs without credentials
    # when masking whole files.
    r"|[a-z][a-z0-9+.-]{0,31}:\/\/[^\s:/@]{1,64}:[^\s@/]{1,128}@"
    r"|authorization\s*:\s*bearer\s+[A-Za-z0-9._-]{12,}"
    # Moory's own credentials: per-agent tokens (identity.py),
    # OAuth access/refresh tokens (oauth.py) and JWTs. Without
    # these a patch/commit carrying a raw Moory token passed the
    # scanner and reads did not mask it.
    r"|moory_(?:oauth_|refresh_)?[a-z0-9]{8}_[A-Za-z0-9_-]{32,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
)

GIT_SECRET_PATTERN = (
    r"-----BEGIN ([A-Z]+ )*PRIVATE KEY( BLOCK)?-----"
    r"|(MOORY_TOKEN|GITHUB_TOKEN)[[:space:]]*=[[:space:]]*[\"']?[A-Za-z0-9_./+=:-]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|AKIA[0-9A-Z]{16,}"
    r"|AIza[0-9A-Za-z_-]{35,}"
    r"|xox[baprs]-[A-Za-z0-9-]{20,}"
    r"|sk_(live|test)_[A-Za-z0-9]{20,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|pypi-[A-Za-z0-9_-]{40,}"
    r"|npm_[A-Za-z0-9]{36,}"
    r"|[a-z][a-z0-9+.-]{0,31}://[^[:space:]/@]{1,64}:[^[:space:]@/]{1,128}@"
    r"|[Aa]uthorization[[:space:]]*:[[:space:]]*[Bb]earer[[:space:]]+[A-Za-z0-9._-]{12,}"
    r"|moory_(oauth_|refresh_)?[a-z0-9]{8}_[A-Za-z0-9_-]{32,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
)

# Configuration is operator-controlled, not a mutable tool argument.
TOOL_PROFILE = os.environ.get("MOORY_TOOL_PROFILE", "all").strip().lower()
if TOOL_PROFILE not in {"all", "core", "research", "github"}:
    raise ValueError("MOORY_TOOL_PROFILE must be all, core, research or github")
READ_ONLY_TEXT = os.environ.get("MOORY_READ_ONLY", "0").strip().lower()
if READ_ONLY_TEXT not in {"0", "1", "true", "false"}:
    raise ValueError("MOORY_READ_ONLY must be 0, 1, true or false")
READ_ONLY = READ_ONLY_TEXT in {"1", "true"}
LOCAL_READ_TOOLS = frozenset({
    "list_projects", "git_status", "list_branches", "recent_commits", "git_diff",
    "list_tracked_files", "read_tracked_file", "read_tracked_files", "search_tracked_code",
    "moory_capabilities", "moory_tool_catalog", "worker_context", "prepare_change_context",
    "worker_benchmark", "validate_changes", "validate_project", "release_readiness",
    "inspect_ci_failure", "code_outline", "server_diagnostics", "find_symbol",
    "find_references", "repo_map", "review_diff", "affected_tests",
    "affected_tests_shadow",
})
CORE_TOOLS = LOCAL_READ_TOOLS | frozenset({
    "sync_project", "checkout_branch", "create_branch", "discard_local_changes",
    "apply_change_set", "apply_unified_patch", "commit_changes", "push_project",
    "github_health",
    "github_get_actions_log", "github_get_workflow_run", "github_list_workflow_runs",
    "github_get_pull_request", "github_create_pull_request",
    "run_tests", "test_job_status", "cancel_test_job",
})
LOG_SNAPSHOT_CACHE: OrderedDict[tuple, dict[str, Any]] = OrderedDict()
LOG_CACHE_LOCK = threading.Lock()
LOG_CACHE_TTL = 120
LOG_CACHE_MAX_BYTES = 8_000_000
LOG_CACHE_ENTRY_MAX_BYTES = 2_000_000
LOG_CACHE_MAX_ENTRIES = 4
METRICS_LOCK = threading.Lock()
TOOL_METRICS: dict[str, dict[str, Any]] = {}
HTTP_METRICS = {"calls": 0, "errors": 0, "response_bytes": 0, "duration_ms_total": 0.0}
BOOT_MONOTONIC = time.monotonic()

# Known-pattern detection is conservative, not a guarantee of detecting every secret.
EVIDENCE_SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----|$)", re.DOTALL), 0),
    (re.compile(SECRET_PATTERN, re.IGNORECASE), 0),
    (re.compile(r"(?i)(\b(?:MOORY_TOKEN|GITHUB_TOKEN|api_key|access_token|client_secret|password)\b[\"']?\s*[:=]\s*)([\"'])([^\r\n]+?)\2"), 3),
    (re.compile(r"(?i)(\bauthorization\s*:\s*(?:bearer|token)\s+)([^\s\"']+)"), 2),
    (re.compile(r"(?i)(\b(?:MOORY_TOKEN|GITHUB_TOKEN|api_key|access_token|client_secret|password)\b[\"']?\s*[:=]\s*[\"']?)([^\s\"'`,;<>]{12,})"), 2),
]


# --- normalized secret scanning (encoded / split forms) ---
# A "view" is (text, segments); segments map view offsets back to
# original offsets: (view_start, source_start, view_len, source_len).
# Identity segments have view_len == source_len; a decoded escape is
# one view char covering several source chars. Detectors run on each
# view and spans are mapped back, so masking blocks the exact
# original bytes and every path (patch/commit/read/log) agrees.
_SECRET_RE = re.compile(SECRET_PATTERN, re.IGNORECASE)
_ESCAPE_RE = re.compile(
    r"\\(?:u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}"
    r"|x[0-9a-fA-F]{2}|[0-7]{3}|[nrtbfv0\\/'\"`_.\- ])"
    r"|%[0-9a-fA-F]{2}"
    r"|&#(?:[0-9]{1,7}|[xX][0-9a-fA-F]{1,6});"
    r"|&(?:amp|lt|gt|quot|apos|lowbar|sol|colon|equals|semi);"
    r"|[\u200b\u200c\u200d\ufeff\u00ad]"
)
_ESCAPE_NAMED = {"amp": "&", "lt": "<", "gt": ">", "quot": '"',
                 "apos": "'", "lowbar": "_", "sol": "/", "colon": ":",
                 "equals": "=", "semi": ";"}
_ESCAPE_SIMPLE = {"n": "\n", "r": "\r", "t": "\t", "b": "\b",
                  "f": "\f", "v": "\v", "0": "\0"}
_CONCAT_SEP_RE = re.compile(
    r"[\"'`][ \t\r\n]{0,128}\)[ \t]{0,16}(?:\+|\.)[ \t]{0,16}\([ \t\r\n]{0,128}[\"'`]"
    r"|[\"'`][ \t\r\n]{0,128}(?:\+|\.|\|\||,)?[ \t\r\n]{0,128}[\"'`]"
    r"|\\[ \t]*\r?\n"
)
_SPLIT_SEP = r"(?:[ \t]{1,4}|[ \t]{0,16}\r?\n[ \t]{0,16})"
_SPLIT_SECRET_RE = re.compile(
    r"(?i)(?:"
    r"m" + _SPLIT_SEP + r"?o" + _SPLIT_SEP + r"?o" + _SPLIT_SEP
    + r"?r" + _SPLIT_SEP + r"?y_(?:oauth_|refresh_)?" + _SPLIT_SEP
    + r"?[a-z0-9]{8}_"
    r"|github_pat_|gh[pousr]_|AKIA|AIza|xox[baprs]-"
    r"|sk_(?:live|test)_|glpat-|pypi-|npm_"
    r"|authorization[ \t]*:[ \t]*bearer"
    r"|(?:MOORY_TOKEN|GITHUB_TOKEN)[ \t]*="
    r")[A-Za-z0-9_.\-]*(?:" + _SPLIT_SEP + r"[A-Za-z0-9_.\-]{4,}){0,8}"
    r"|(?i:eyJ)(?:[A-Za-z0-9_-]{4,}|" + _SPLIT_SEP
    + r"[A-Za-z0-9_-]{4,}){1,6}[ \t\r\n]{0,8}\."
    r"(?:[A-Za-z0-9_-]{4,}|" + _SPLIT_SEP + r"[A-Za-z0-9_-]{4,}){1,6}"
    r"[ \t\r\n]{0,8}\."
    r"(?:[A-Za-z0-9_-]{4,}|" + _SPLIT_SEP + r"[A-Za-z0-9_-]{4,}){1,6}"
)
_PASSPHRASE_RE = re.compile(
    r"(?im)(?:^[ \t]{0,16}(?:export[ \t]+)?|[ \t]|[?&])"
    r"[\"']?(?:password|passwd|passphrase|api_key|access_token"
    r"|client_secret|moory_token|github_token)[\"']?[ \t]*[:=][ \t]*"
    r"([A-Za-z0-9!@#$%^&*._+\-]{2,}"
    r"(?:[ \t]+[A-Za-z0-9!@#$%^&*._+\-]{2,}){1,7})"
    r"[ \t]*(?:\r?$|&)"
)
_PASSPHRASE_STOP = {
    "the", "a", "an", "is", "are", "not", "no", "yes", "true",
    "false", "none", "null", "required", "optional", "available",
    "missing", "empty", "redacted", "example", "placeholder",
    "your", "insert", "enter", "change", "me", "please",
    "for", "all", "users", "user", "must", "should", "will",
    "with", "this", "that", "from", "when", "then", "than",
}
_B64_CANDIDATE_RE = re.compile(
    r"(?:[A-Za-z0-9+/=]{24,76}[ \t]*\r?\n){1,40}[A-Za-z0-9+/=]{8,76}"
    r"|[A-Za-z0-9+/=_-]{48,2048}"
)
_HEX_CANDIDATE_RE = re.compile(r"[0-9a-fA-F]{96,4096}")
_SPLIT_ANCHORS = ("moory", "moo", "m o", "ghp_", "gho_", "ghu_", "ghs_",
                  "ghr_", "github_pat", "akia", "aiza", "xox",
                  "sk_live", "sk_test", "glpat", "pypi", "npm_",
                  "eyj", "bearer", "moory_token", "github_token")
_PASSPHRASE_ANCHORS = ("password", "passwd", "passphrase", "api_key",
                       "access_token", "client_secret", "moory_token",
                       "github_token")
_HAS_LOWER = re.compile(r"[a-z]")
_HAS_UPPER = re.compile(r"[A-Z]")
_HAS_DIGIT = re.compile(r"[0-9]")
_DECODE_BUDGET_CHARS = 512_000
_DECODE_MAX_CANDIDATES = 300


def _decode_escape(raw: str) -> str:
    if raw.startswith("%"):
        value = int(raw[1:], 16)
        return chr(value) if 32 <= value < 127 else raw
    if raw.startswith("&#"):
        body = raw[2:-1]
        value = int(body[1:], 16) if body[:1] in "xX" else int(body)
        return chr(value) if 0 < value < 0x110000 and not 0xD800 <= value < 0xE000 else raw
    if raw.startswith("&"):
        return _ESCAPE_NAMED.get(raw[1:-1], raw)
    if raw.startswith("\\"):
        body = raw[1:]
        if body.startswith("u{"):
            value = int(body[2:-1], 16)
        elif body[:1] in "uUx":
            value = int(body[1:], 16)
        elif body.isdigit() and len(body) == 3:
            value = int(body, 8)
        else:
            return _ESCAPE_SIMPLE.get(body, body)
        return chr(value) if 0 < value < 0x110000 and not 0xD800 <= value < 0xE000 else raw
    return ""  # zero-width / soft hyphen: dropped


def _map_range(view, start, end):
    """Yield source segments covering view range [start, end)."""
    _text, segments, starts, _joins = view
    index = max(0, bisect.bisect_right(starts, start) - 1)
    for position in range(index, len(segments)):
        vstart, sstart, vlen, slen = segments[position]
        vend = vstart + vlen
        if vend <= start:
            continue
        if vstart >= end:
            break
        lo = max(start, vstart)
        hi = min(end, vend)
        if slen == vlen:
            yield (sstart + (lo - vstart), hi - lo, hi - lo)
        else:
            yield (sstart, hi - lo, slen)


def _transform(view, pattern, replace, *, record_joins=False):
    """Apply regex replacements, composing the offset mapping."""
    text = view[0]
    pieces = []
    joins = []
    out_segments = []
    out_len = 0
    position = 0
    changed = False
    for match in pattern.finditer(text):
        replacement = replace(match.group(0))
        if replacement == match.group(0):
            continue
        changed = True
        if match.start() > position:
            chunk = text[position:match.start()]
            pieces.append(chunk)
            for sstart, vlen, slen in _map_range(
                    view, position, match.start()):
                out_segments.append((out_len, sstart, vlen, slen))
                out_len += vlen
        if record_joins and not replacement:
            joins.append(out_len)
        if replacement:
            pieces.append(replacement)
            source = list(_map_range(view, match.start(), match.end()))
            sstart = source[0][0]
            send = max(s + sl for s, _vl, sl in source)
            out_segments.append(
                (out_len, sstart, len(replacement), send - sstart))
            out_len += len(replacement)
        position = match.end()
    if not changed:
        return None
    if position < len(text):
        pieces.append(text[position:])
        for sstart, vlen, slen in _map_range(view, position, len(text)):
            out_segments.append((out_len, sstart, vlen, slen))
            out_len += vlen
    return ("".join(pieces), out_segments,
            [s[0] for s in out_segments], tuple(joins))


def _view_span(view, start, end):
    pieces = list(_map_range(view, start, end))
    if not pieces:
        return None
    return (pieces[0][0],
            max(sstart + slen for sstart, _vlen, slen in pieces))


def _decoded_has_secret(text: str, depth: int) -> bool:
    if _SECRET_RE.search(text):
        return True
    if depth <= 0:
        return False
    budget = [_DECODE_BUDGET_CHARS, _DECODE_MAX_CANDIDATES]
    return bool(_encoded_spans(text, depth - 1, budget))


def _try_decode(candidate: str):
    compact = re.sub(r"[ \t\r\n]+", "", candidate)
    if len(compact) % 4 == 1:
        return None
    padded = compact + "=" * (-len(compact) % 4)
    try:
        raw = base64.b64decode(
            padded.translate(str.maketrans("-_", "+/")), validate=True)
    except (ValueError, binascii.Error):
        return None
    return raw.decode("latin-1")


def _encoded_spans(text, depth, budget):
    spans = []
    for match in _B64_CANDIDATE_RE.finditer(text):
        candidate = match.group(0)
        if budget[0] <= 0 or budget[1] <= 0:
            break
        # Ordinary identifiers/hashes rarely mix all three classes;
        # base64 of a token almost always does.
        if not (_HAS_LOWER.search(candidate)
                and _HAS_UPPER.search(candidate)
                and _HAS_DIGIT.search(candidate)):
            continue
        budget[0] -= len(candidate)
        budget[1] -= 1
        decoded = _try_decode(candidate)
        if decoded is not None and _decoded_has_secret(decoded, depth):
            spans.append(match.span())
    for match in _HEX_CANDIDATE_RE.finditer(text):
        candidate = match.group(0)
        if budget[0] <= 0 or budget[1] <= 0:
            break
        if len(candidate) % 2:
            candidate = candidate[:-1]
        budget[0] -= len(candidate)
        budget[1] -= 1
        try:
            decoded = bytes.fromhex(candidate).decode("latin-1")
        except ValueError:
            continue
        if _decoded_has_secret(decoded, depth):
            spans.append(match.span())
    return spans


def _split_spans(text):
    spans = []
    position = 0
    while position < len(text):
        match = _SPLIT_SECRET_RE.search(text, position)
        if match is None:
            break
        raw = match.group(0)
        parts = re.split("(" + _SPLIT_SEP + ")", raw)
        joined = ""
        offset = 0
        separator_seen = False
        resume = len(raw)
        for index in range(0, len(parts), 2):
            joined += parts[index]
            offset += len(parts[index])
            cleaned = re.sub(
                r"[ \t\r\n]+(?=\.)|(?<=\.)[ \t\r\n]+", "", joined)
            if _SECRET_RE.search(cleaned):
                # Shortest sufficient prefix: do not swallow the
                # following lines/words into this span, and resume
                # after it so a later split form is still found.
                resume = offset
                body = (cleaned.split("_", 1)[-1]
                        if "_" in cleaned else cleaned)
                if separator_seen and any(
                        c.isdigit() or c.isupper() or c in "-_"
                        for c in body):
                    spans.append((match.start(), match.start() + offset))
                break
            if index + 1 < len(parts):
                separator_seen = True
                offset += len(parts[index + 1])
        position = match.start() + max(resume, 1)
    return spans


def _passphrase_spans(text):
    spans = []
    for match in _PASSPHRASE_RE.finditer(text):
        value = match.group(1)
        words = value.split()
        if len(value) < 12 or len(words) < 2:
            continue
        stopped = sum(word.lower() in _PASSPHRASE_STOP for word in words)
        if stopped * 2 >= len(words):
            continue
        if any(word.lower() in {"redacted", "example", "placeholder"}
               for word in words):
            continue
        spans.append(match.span(1))
    return spans


def _secret_views(text):
    identity = (text, [(0, 0, len(text), len(text))], [0], ())
    views = [identity]
    escaped = None
    if any(mark in text for mark in ("\\", "%", "&", "\u200b",
                                     "\u200c", "\u200d", "\ufeff",
                                     "\u00ad")):
        escaped = _transform(identity, _ESCAPE_RE, _decode_escape)
        if escaped is not None:
            views.append(escaped)
    if any(mark in text for mark in ('"', "'", "`", "\\")):
        for base in [identity] + ([escaped] if escaped else []):
            joined = _transform(base, _CONCAT_SEP_RE, lambda _raw: "",
                                record_joins=True)
            if joined is not None and joined[0] != base[0]:
                views.append(joined)
    seen = set()
    unique = []
    for view in views:
        if view[0] not in seen:
            seen.add(view[0])
            unique.append(view)
    return unique


def _secret_spans(text: str, *, first_only: bool = False):
    """Original-text spans of plain, encoded or split secrets."""
    if not text:
        return []
    spans = []
    budget = [_DECODE_BUDGET_CHARS, _DECODE_MAX_CANDIDATES]
    for view in _secret_views(text):
        view_text = view[0]
        found = [match.span() for match in _SECRET_RE.finditer(view_text)]
        lowered = view_text.lower()
        if any(anchor in lowered for anchor in _SPLIT_ANCHORS):
            found += _split_spans(view_text)
        if any(anchor in lowered for anchor in _PASSPHRASE_ANCHORS):
            found += _passphrase_spans(view_text)
        found += _encoded_spans(view_text, 1, budget)
        joins = view[3]
        for start, end in found:
            # A match glued from many list elements is ordinary data,
            # not a concatenated secret: at most five pieces.
            if joins and (bisect.bisect_left(joins, end)
                          - bisect.bisect_right(joins, start)) > 4:
                continue
            mapped = _view_span(view, start, end)
            if mapped is not None and mapped[1] > mapped[0]:
                spans.append(mapped)
                if first_only:
                    return spans
    return spans


def _contains_secret(text: str) -> bool:
    return bool(_secret_spans(text, first_only=True))


def _file_contains_secret(path: Path) -> bool:
    """Chunked scan of a staged file; overlap keeps boundary
    tokens whole. Beyond the cap the raw git-grep backstop in
    commit_changes still applies."""
    tail = ""
    scanned = 0
    with path.open("rb") as handle:
        while scanned <= 128 * 1024 * 1024:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            scanned += len(chunk)
            text = tail + chunk.decode("utf-8", "replace")
            if _contains_secret(text):
                return True
            tail = text[-32768:]
    return False


def _mask_sensitive_text(text: str) -> tuple[str, list[dict[str, int]]]:
    """Mask whole-source spans before pagination, preserving character/line positions."""
    spans = []
    for pattern, group in EVIDENCE_SECRET_PATTERNS:
        for match in pattern.finditer(text):
            spans.append(match.span(group))
    spans.extend(_secret_spans(text))
    merged: list[list[int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    chunks = []
    position = 0
    for start, end in merged:
        chunks.append(text[position:start])
        chunks.append("".join(char if char in "\r\n" else "*" for char in text[start:end]))
        position = end
    chunks.append(text[position:])
    return "".join(chunks), [{"start": start, "end": end} for start, end in merged]


# Masking is the most expensive part of a large read (five regexes
# over the whole file) and chunked reads/search previews repeat it
# for identical bytes. Cache by content hash, byte-capped LRU;
# semantics are identical to _mask_sensitive_text.
_MASK_CACHE: OrderedDict[str, tuple[str, list[dict[str, int]]]] = OrderedDict()
_MASK_CACHE_LOCK = threading.Lock()
_MASK_CACHE_MAX_BYTES = 8_000_000
_MASK_CACHE_BYTES = 0
_MASK_CACHE_MIN_CHARS = 4096


def _mask_cache_entry_size(masked: str, spans: list[dict[str, int]]) -> int:
    # Count the span dicts too: a secret-dense file can carry
    # ~100k spans whose dicts dwarf the masked text itself.
    # Measured ~248 bytes/span (dict + two ints + list slot);
    # 72 undercounted ~3.4x, so the 8MB cap held ~23MB real.
    return len(masked.encode("utf-8", "surrogatepass")) + 256 * len(spans) + 128


def _mask_sensitive_text_cached(text: str) -> tuple[str, list[dict[str, int]]]:
    global _MASK_CACHE_BYTES
    if len(text) < _MASK_CACHE_MIN_CHARS:
        return _mask_sensitive_text(text)
    key = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    with _MASK_CACHE_LOCK:
        hit = _MASK_CACHE.get(key)
        if hit is not None:
            _MASK_CACHE.move_to_end(key)
            return hit[0], [dict(span) for span in hit[1]]
    masked, spans = _mask_sensitive_text(text)
    size = _mask_cache_entry_size(masked, spans)
    if size <= _MASK_CACHE_MAX_BYTES:
        with _MASK_CACHE_LOCK:
            old = _MASK_CACHE.pop(key, None)
            if old is not None:
                _MASK_CACHE_BYTES -= _mask_cache_entry_size(old[0], old[1])
            _MASK_CACHE[key] = (masked, [dict(span) for span in spans])
            _MASK_CACHE_BYTES += size
            while _MASK_CACHE_BYTES > _MASK_CACHE_MAX_BYTES and len(_MASK_CACHE) > 1:
                _, evicted = _MASK_CACHE.popitem(last=False)
                _MASK_CACHE_BYTES -= _mask_cache_entry_size(evicted[0], evicted[1])
    return masked, spans


def _safe_payload(value: Any) -> tuple[Any, int]:
    if isinstance(value, str):
        clean, spans = _mask_sensitive_text(value)
        return clean, len(spans)
    if isinstance(value, list):
        cleaned = [_safe_payload(item) for item in value]
        return [item[0] for item in cleaned], sum(item[1] for item in cleaned)
    if isinstance(value, dict):
        result = {}
        total = 0
        for key, item in value.items():
            if isinstance(key, str) and _mask_sensitive_text(key)[1]:
                # Do not collapse two secret-bearing keys into one masked key.
                raise ValueError("Sensitive output key blocked; no raw payload returned")
            if isinstance(key, str) and key.casefold() in {"password", "passwd", "token", "api_key", "access_token", "refresh_token", "client_secret", "private_key", "secret", "authorization", "moory_token", "github_token"} and isinstance(item, str) and item:
                clean = "".join(char if char in "\r\n" else "*" for char in item)
                count = 1
            else:
                clean, count = _safe_payload(item)
            result[key] = clean
            total += count
        return result, total
    return value, 0


def _is_read_tool(name: str) -> bool:
    return name in READ_TOOLS


def _tool_exposed(name: str) -> bool:
    if READ_ONLY and not _is_read_tool(name):
        return False
    if TOOL_PROFILE == "all":
        return True
    if TOOL_PROFILE == "core":
        return name in CORE_TOOLS
    if TOOL_PROFILE == "research":
        return _is_read_tool(name)
    return name.startswith("github_") or name in {"server_diagnostics", "moory_capabilities", "moory_tool_catalog"}


# Explicit scope table for every registered tool. This replaces the
# old prefix/marker heuristics, under which a newly added tool
# silently inherited a scope from its name (merge/delete-branch/
# release are plain "write" today; moving destructive operations to
# admin is an owner decision, not done here). Behaviour is unchanged
# for all current tools; tests/test_scope_table.py fails if a tool
# is registered without an explicit entry.
READ_TOOLS = frozenset({
    "list_projects", "git_status", "list_branches", "recent_commits",
    "git_diff", "list_tracked_files", "read_tracked_file", "read_tracked_files",
    "search_tracked_code", "moory_capabilities", "code_outline", "server_diagnostics",
    "moory_tool_catalog", "worker_context", "prepare_change_context", "worker_benchmark",
    "find_symbol", "find_references", "repo_map", "affected_tests",
    "affected_tests_shadow", "review_diff", "validate_changes", "validate_project",
    "github_health", "github_permission_diagnostics", "github_repo_summary", "github_list_issues",
    "github_get_issue", "github_list_pull_requests", "github_get_pull_request", "release_readiness",
    "github_list_releases", "github_get_release", "github_list_workflow_runs", "github_get_workflow_run",
    "github_get_actions_log", "inspect_ci_failure", "github_list_artifacts", "github_list_deployments",
    "github_get_deployment", "github_list_environments", "github_get_environment", "github_list_actions_variables",
    "github_get_pages", "github_list_workflows", "github_get_workflow", "github_list_commit_checks",
    "github_get_check_run", "github_list_commit_statuses", "github_list_repository_artifacts", "github_get_artifact",
    "github_list_secret_scanning_alerts", "github_get_secret_scanning_alert", "github_list_secret_scanning_locations", "github_list_code_scanning_alerts",
    "github_get_code_scanning_alert", "github_list_dependabot_alerts", "github_get_dependabot_alert", "github_list_code_quality_findings",
    "github_list_secret_scanning_bypass_requests", "github_get_secret_scanning_bypass_request", "github_list_repository_security_advisories", "github_get_repository_security_advisory",
    "github_get_sbom", "github_list_attestations", "github_list_packages", "github_list_package_versions",
    "github_list_artifact_metadata", "github_list_labels", "github_list_milestones", "github_get_requested_reviewers",
    "github_list_discussions", "github_get_discussion", "github_get_pull_request_queue_state", "github_get_repository_settings",
    "github_list_collaborators", "github_list_repository_invitations", "github_list_rulesets", "github_get_ruleset",
    "github_get_custom_property_values",
})
WRITE_TOOLS = frozenset({
    "sync_project", "checkout_branch", "create_branch", "delete_branch",
    "discard_local_changes", "apply_unified_patch", "apply_change_set", "commit_changes",
    "push_project", "github_create_issue", "github_update_issue", "github_comment_issue",
    "github_create_pull_request", "github_mark_pull_request_ready", "github_update_pull_request", "github_comment_pull_request",
    "github_comment_pull_request_line", "github_submit_pull_request_review", "github_merge_pull_request", "github_rerun_workflow",
    "github_cancel_workflow", "github_dispatch_workflow", "github_create_release", "github_update_release",
    "github_set_workflow_state", "github_create_check_run", "github_update_check_run", "github_create_commit_status",
    "github_create_repository_security_advisory", "github_update_repository_security_advisory", "github_create_attestation", "github_submit_dependency_snapshot",
    "github_create_artifact_storage_record", "github_upsert_label", "github_upsert_milestone", "github_request_pull_request_reviewers",
    "github_add_issue_assignees", "github_create_discussion", "github_comment_discussion", "github_set_pull_request_queue_state",
    "github_update_discussion",
})
ADMIN_TOOLS = frozenset({
    "github_create_deployment", "github_create_deployment_status", "github_upsert_environment", "github_upsert_actions_variable",
    "github_configure_pages", "github_request_pages_build", "github_update_secret_scanning_alert", "github_update_code_scanning_alert",
    "github_create_artifact_deployment_record", "github_update_repository_settings", "github_upsert_collaborator", "github_upsert_ruleset",
    "github_update_custom_property_values",
})
EXECUTE_TOOLS = frozenset({
    "run_tests", "test_job_status", "cancel_test_job",
})
TOOL_SCOPES = {
    **{name: "moory:read" for name in READ_TOOLS},
    **{name: "moory:write" for name in WRITE_TOOLS},
    **{name: "moory:admin" for name in ADMIN_TOOLS},
    **{name: "moory:execute" for name in EXECUTE_TOOLS},
}

def _required_scope(name: str) -> str:
    # Unknown names fail closed as admin instead of inheriting a
    # scope from their spelling.
    return TOOL_SCOPES.get(name, "moory:admin")


def _identity_tool_allowed(name: str, identity: Identity | None) -> bool:
    if identity is None:
        return True  # local operator / direct call; HTTP layer enforces auth
    if identity.read_only and not _is_read_tool(name):
        return False
    if not identity.has_scope(_required_scope(name)):
        return False
    profile = identity.tool_profile
    if profile == "core":
        return name in CORE_TOOLS
    if profile == "research":
        return _is_read_tool(name)
    if profile == "github":
        return name.startswith("github_") or name in {"server_diagnostics", "moory_capabilities", "moory_tool_catalog"}
    return True


# Admission control: the service runs under CPUQuota=25% (a quarter
# core) with a 40-thread anyio pool and no global cap, so a burst of
# heavy calls piled up threads/processes and starved light calls
# (the affected_tests incident). Heavy tools get a small gate,
# everything gets a generous global cap; excess load is shed with a
# retryable error instead of queueing unbounded duplicate work.
#
# A call waiting on a project/symbol lock does no work, so it must
# not hold admission slots: one writer plus nine same-project
# waiters used to fill the global cap and shed light tools and
# other projects. Such waiters park their slots while queued and
# resume through a strict FIFO gate queue (no barging, so a queued
# waiter cannot starve under a stream of newcomers). Parking is
# deadlock-free: lock waiters hold no slots, slot holders either
# run to completion or park before waiting on a lock, and gates
# are always resumed heavy-before-global, the admission order.
HEAVY_TOOLS = frozenset({
    "search_tracked_code", "worker_context", "prepare_change_context",
    "repo_map", "find_symbol", "find_references", "affected_tests",
    "affected_tests_shadow", "validate_project", "review_diff",
    "worker_benchmark", "read_tracked_files",
    # Log download+expand+redact (20MB zip / 25MB text) is the
    # same pile-up profile the gate exists for.
    "github_get_actions_log", "inspect_ci_failure",
})


class _FairGate:
    """Bounded semaphore with a strict FIFO queue and no barging.

    A non-blocking acquire only succeeds when a slot is free and
    nobody is queued; blocking acquires (parked lock waiters
    resuming) are served in arrival order. Over-release raises,
    like BoundedSemaphore, so slot leaks stay loud.
    """

    def __init__(self, capacity: int):
        self._capacity = capacity
        self._available = capacity
        self._queue: deque = deque()
        self._cond = threading.Condition()

    def acquire(self, blocking: bool = True,
                timeout: float | None = None) -> bool:
        with self._cond:
            if not blocking:
                if self._available > 0 and not self._queue:
                    self._available -= 1
                    return True
                return False
            ticket = object()
            self._queue.append(ticket)
            deadline = (None if timeout is None
                        else time.monotonic() + timeout)
            try:
                while True:
                    if self._available > 0 and self._queue[0] is ticket:
                        self._queue.popleft()
                        self._available -= 1
                        # More slots may serve the next head too.
                        self._cond.notify_all()
                        return True
                    if deadline is not None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return False
                        self._cond.wait(remaining)
                    else:
                        self._cond.wait()
            finally:
                if ticket in self._queue:
                    self._queue.remove(ticket)
                    self._cond.notify_all()

    def release(self) -> None:
        with self._cond:
            if self._available >= self._capacity:
                raise ValueError("FairGate released too many times")
            self._available += 1
            self._cond.notify_all()

    def available(self) -> int:
        with self._cond:
            return self._available

    def waiting(self) -> int:
        with self._cond:
            return len(self._queue)


class _FairLock:
    """FIFO lock; optionally reentrant for the owning thread.

    threading.Lock/RLock let newcomers barge ahead of queued
    waiters, so under a steady stream a waiter can starve. Here
    only the queue head may take a free lock. Release by another
    thread is allowed, matching threading.Lock.
    """

    def __init__(self, reentrant: bool = False):
        self._reentrant = reentrant
        self._owner: int | None = None
        self._depth = 0
        self._queue: deque = deque()
        self._cond = threading.Condition()

    def owned_by_current(self) -> bool:
        with self._cond:
            return self._depth > 0 and self._owner == threading.get_ident()

    def locked(self) -> bool:
        with self._cond:
            return self._depth > 0

    def acquire(self, blocking: bool = True,
                timeout: float | None = None) -> bool:
        me = threading.get_ident()
        with self._cond:
            if self._reentrant and self._depth > 0 and self._owner == me:
                self._depth += 1
                return True
            if not blocking:
                if self._depth == 0 and not self._queue:
                    self._owner, self._depth = me, 1
                    return True
                return False
            ticket = object()
            self._queue.append(ticket)
            deadline = (None if timeout is None
                        else time.monotonic() + timeout)
            try:
                while True:
                    if self._depth == 0 and self._queue[0] is ticket:
                        self._queue.popleft()
                        self._owner, self._depth = me, 1
                        return True
                    if deadline is not None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return False
                        self._cond.wait(remaining)
                    else:
                        self._cond.wait()
            finally:
                if ticket in self._queue:
                    self._queue.remove(ticket)
                    self._cond.notify_all()

    def release(self) -> None:
        with self._cond:
            if self._depth == 0:
                raise RuntimeError("release unlocked _FairLock")
            self._depth -= 1
            if self._depth == 0:
                self._owner = None
                self._cond.notify_all()

    def __enter__(self) -> "_FairLock":
        self.acquire()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.release()


_HEAVY_GATE = _FairGate(2)
# 10, not 12/16: each git tool costs its anyio thread + git
# process + 2 reader threads (4 tasks), and up to 4 run_tests
# staging threads run outside this gate with the same git cost.
_GLOBAL_GATE = _FairGate(10)
# Parked lock waiters still occupy anyio pool threads, so total
# in-flight calls (running + parked + resuming) stay capped:
# 1 main + 14 in-flight + 10 active git tools * 3 extra tasks
# (git + 2 readers) + 4 staging * 4 = 61 < TasksMax=64.
_MAX_INFLIGHT_CALLS = 14
_INFLIGHT_GATE = _FairGate(_MAX_INFLIGHT_CALLS)


class _AdmissionHandle:
    """One call's parkable admission slots (heavy, then global).

    park() releases the slots while the call waits on a lock;
    resume() reacquires them in FIFO order before work resumes.
    release_all() at call end is idempotent and closes the
    handle, so a worker thread abandoned by cancellation can
    neither leak nor reacquire a slot afterwards.
    """

    def __init__(self, gates: list[_FairGate]):
        self._gates = gates
        self._held = [True] * len(gates)
        self._park_depth = 0
        self._closed = False
        self._lock = threading.Lock()

    def park(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._park_depth += 1
            if self._park_depth > 1:
                return
            releasing = [gate for gate, held
                         in zip(self._gates, self._held) if held]
            self._held = [False] * len(self._gates)
        for gate in reversed(releasing):
            gate.release()

    def resume(self) -> None:
        with self._lock:
            if self._closed or self._park_depth == 0:
                return
            self._park_depth -= 1
            if self._park_depth > 0:
                return
            pending = [(index, gate) for index, gate
                       in enumerate(self._gates) if not self._held[index]]
        for index, gate in pending:
            gate.acquire()
            with self._lock:
                closed = self._closed
                if not closed:
                    self._held[index] = True
            if closed:
                gate.release()
                return

    def release_all(self) -> None:
        with self._lock:
            self._closed = True
            self._park_depth = 0
            releasing = [gate for gate, held
                         in zip(self._gates, self._held) if held]
            self._held = [False] * len(self._gates)
        for gate in reversed(releasing):
            gate.release()


_CURRENT_ADMISSION: contextvars.ContextVar[_AdmissionHandle | None] = \
    contextvars.ContextVar("moory_admission", default=None)


@contextlib.contextmanager
def _parked_admission():
    """Release this call's admission slots for the block's wait."""
    handle = _CURRENT_ADMISSION.get()
    if handle is None:
        yield
        return
    handle.park()
    try:
        yield
    finally:
        handle.resume()


# Cooperative cancellation: a sync worker thread cannot be killed,
# so a disconnected client sets this event and heavy loops / git
# waits stop at their next checkpoint. Admission stays accounted
# until the worker actually stops (bounded by the grace below);
# releasing slots while abandoned work kept burning the quarter
# core let retries pile new work on top and saturated the server.
_CURRENT_CANCEL: contextvars.ContextVar[threading.Event | None] = \
    contextvars.ContextVar("moory_cancel", default=None)
_CANCEL_GRACE_SECONDS = 5.0


def _cancel_requested() -> bool:
    event = _CURRENT_CANCEL.get()
    return event is not None and event.is_set()


def _sanitize_result(result: Any) -> tuple[Any, int, bool]:
    """Mask a tool result; CPU work, run off the event loop.

    Masking on the loop stalled admission shedding, light tools
    and shutdown under load. structured_content and the text block
    usually carry the same dict: mask it once and reuse.
    Returns (result, redactions, failed).
    """
    structured, count = _safe_payload(result.structured_content)
    redactions = count
    failed = False
    blocks = []
    for block in result.content:
        if not isinstance(block, TextContent):
            blocks.append(block)
            continue
        try:
            parsed = json.loads(block.text)
        except (ValueError, TypeError):
            text, spans = _mask_sensitive_text(block.text)
            redactions += len(spans)
        else:
            if isinstance(parsed, dict) and \
                    parsed == result.structured_content and \
                    isinstance(structured, dict):
                safe = dict(structured)
            else:
                safe, count = _safe_payload(parsed)
                redactions += count
            if isinstance(safe, dict) and safe.get("ok") is False and "error_code" not in safe:
                safe = {**safe, "error_code": "operation_failed", "retryable": False,
                        "stage": safe.get("stage", "internal")}
            failed = failed or isinstance(safe, dict) and safe.get("ok") is False
            try:
                text = json.dumps(safe, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            except (ValueError, TypeError):
                text, spans = _mask_sensitive_text(block.text)
                redactions += len(spans)
        blocks.append(block.model_copy(update={"text": text}))
    if redactions:
        blocks.append(TextContent(type="text", text="Moory masked detected credential content. Masked values are not available through this tool."))
    return (result.model_copy(update={"content": blocks,
                                      "structured_content": structured}),
            redactions, failed)


class CompactMCPServer(MCPServer):
    """Compact and sanitize text outputs; preserve schemas and structured content."""

    def tool(self, *args: Any, **kwargs: Any) -> Any:
        def register(function: Any) -> Any:
            name = kwargs.get("name") or function.__name__
            if not _tool_exposed(name):
                return function
            if not hasattr(self, "_moory_registered_names"):
                self._moory_registered_names = set()
            self._moory_registered_names.add(name)
            readonly = _is_read_tool(name)
            options = {**kwargs, "annotations": ToolAnnotations(
                read_only_hint=readonly, destructive_hint=not readonly,
                idempotent_hint=readonly, open_world_hint=True,
            )}
            return super(CompactMCPServer, self).tool(*args, **options)(function)
        return register

    async def list_tools(self) -> Any:
        tools = await super().list_tools()
        identity = CURRENT_IDENTITY.get()
        if identity is None:
            return tools
        return [tool for tool in tools if _identity_tool_allowed(tool.name, identity)]

    async def call_tool(self, name: str, arguments: dict[str, Any], context: Any = None) -> Any:
        started = time.monotonic()
        result = None
        redactions = 0
        failed = False
        _admission = None
        _admission_token = None
        _cancel_token = None
        _inflight = False
        _gates = []
        try:
            # Explicit defense if a client retained an old write schema.
            if not _tool_exposed(name):
                failed = True
                result = CallToolResult(is_error=True, content=[TextContent(type="text", text="Tool is disabled by the server's operator-controlled policy.")])
                return result
            identity = CURRENT_IDENTITY.get()
            if identity is not None and not _identity_tool_allowed(name, identity):
                failed = True
                audit("authz_denied", str(arguments.get("project", "")), False,
                      f"tool={name} scope={_required_scope(name)}")
                payload = _err("insufficient_scope",
                               f"Identity {identity.agent_id} may not call {name}",
                               stage="authorization", required_scope=_required_scope(name))
                result = CallToolResult(is_error=True, content=[TextContent(type="text", text=json.dumps(payload))])
                return result
            project_arg = arguments.get("project")
            if identity is not None and isinstance(project_arg, str) and project_arg \
                    and not identity.project_allowed(project_arg):
                failed = True
                audit("authz_denied", project_arg, False, f"tool={name} project_not_allowed")
                payload = _err("project_not_allowed",
                               f"Identity {identity.agent_id} may not access project {project_arg}",
                               stage="authorization")
                result = CallToolResult(is_error=True, content=[TextContent(type="text", text=json.dumps(payload))])
                return result
            # Light reads bypass the in-flight cap: parked lock
            # waiters fill it while doing no work, and the global
            # gate still bounds how many light tools execute.
            _needs_inflight = name in HEAVY_TOOLS or \
                not _is_read_tool(name)
            if _needs_inflight and \
                    not _INFLIGHT_GATE.acquire(blocking=False):
                failed = True
                payload = _err("tool_busy",
                               "Server is at its concurrency cap; retry shortly",
                               retryable=True, stage="admission",
                               retry_after_seconds=2)
                result = CallToolResult(is_error=True, content=[TextContent(type="text", text=json.dumps(payload))])
                return result
            _inflight = _needs_inflight
            if name in HEAVY_TOOLS:
                if not _HEAVY_GATE.acquire(blocking=False):
                    failed = True
                    payload = _err("tool_busy",
                                   f"Another heavy tool is already running; retry {name} shortly",
                                   retryable=True, stage="admission",
                                   retry_after_seconds=2)
                    result = CallToolResult(is_error=True, content=[TextContent(type="text", text=json.dumps(payload))])
                    return result
                _gates.append(_HEAVY_GATE)
            if not _GLOBAL_GATE.acquire(blocking=False):
                failed = True
                payload = _err("tool_busy",
                               "Server is at its concurrency cap; retry shortly",
                               retryable=True, stage="admission",
                               retry_after_seconds=2)
                result = CallToolResult(is_error=True, content=[TextContent(type="text", text=json.dumps(payload))])
                return result
            _gates.append(_GLOBAL_GATE)
            _admission = _AdmissionHandle(_gates)
            _admission_token = _CURRENT_ADMISSION.set(_admission)
            _cancel_event = threading.Event()
            _cancel_token = _CURRENT_CANCEL.set(_cancel_event)

            async def _run() -> Any:
                inner = await super(CompactMCPServer, self).call_tool(
                    name, arguments, context)
                if not isinstance(inner, CallToolResult):
                    return inner, 0, False
                return await asyncio.to_thread(_sanitize_result, inner)

            _task = asyncio.ensure_future(_run())
            try:
                result, redactions, _failed = \
                    await asyncio.shield(_task)
                failed = failed or _failed
            except asyncio.CancelledError:
                # Client disconnected (or shutdown): stop the
                # worker cooperatively and keep its admission
                # slots accounted until it stops, bounded so
                # shutdown still finishes inside TimeoutStopSec.
                _cancel_event.set()
                # Poll instead of wait_for: after cancellation is
                # delivered, a timeout context may expire at once
                # (Python 3.13), releasing slots while the worker
                # still runs.
                _grace_deadline = (asyncio.get_running_loop().time()
                                   + _CANCEL_GRACE_SECONDS)
                try:
                    while not _task.done() and \
                            asyncio.get_running_loop().time() \
                            < _grace_deadline:
                        await asyncio.sleep(0.01)
                except BaseException:
                    pass
                raise
            return result
        except Exception as error:
            failed = True
            text, spans = _mask_sensitive_text(str(error))
            redactions += len(spans)
            payload = _err("internal_error", f"{type(error).__name__}: {text[:800]}", stage="internal")
            result = CallToolResult(is_error=True, content=[TextContent(type="text", text=json.dumps(payload, ensure_ascii=False))])
            return result
        finally:
            if _admission_token is not None:
                _CURRENT_ADMISSION.reset(_admission_token)
            if _cancel_token is not None:
                _CURRENT_CANCEL.reset(_cancel_token)
            if _admission is not None:
                _admission.release_all()
            else:
                # Shed after taking a gate but before the handle
                # existed (heavy/global gate full): release what
                # was taken so no slot leaks.
                for _gate in reversed(_gates):
                    _gate.release()
            if _inflight:
                _INFLIGHT_GATE.release()
            elapsed = round((time.monotonic() - started) * 1000, 3)
            size = sum(len(block.text.encode("utf-8")) for block in result.content if isinstance(block, TextContent)) if isinstance(result, CallToolResult) else 0
            with METRICS_LOCK:
                # Unknown tool names never grow metrics without bound.
                if name in getattr(self, "_moory_registered_names", set()) and (name in TOOL_METRICS or len(TOOL_METRICS) < 256):
                    item = TOOL_METRICS.setdefault(name, {"calls": 0, "errors": 0, "duration_ms_total": 0.0, "text_bytes_total": 0, "redaction_events": 0})
                    item["calls"] += 1
                    item["errors"] += int(failed or isinstance(result, CallToolResult) and result.is_error)
                    item["duration_ms_total"] = round(item["duration_ms_total"] + elapsed, 3)
                    item["text_bytes_total"] += size
                    item["redaction_events"] += int(bool(redactions))


OPERATION_AUTHORIZATION_GUIDANCE = 'For an operation the user has already explicitly requested, the agent fills the exact confirmation field as an internal operation marker. Do not require the user to repeat or type a magic phrase. If intent, target, scope or an irreversible consequence is unclear, ask a concise clarification. This does not authorize unrelated actions or bypass authentication, allowlists, read-only policy, validation, audit or GitHub protections.'


CI_BATCHING_GUIDANCE = (
    "Local-first, batched CI: for a small Python change, select affected tests with "
    "affected_tests, run them locally with run_tests when moory:execute and an enabled "
    "profile are available, and commit locally on the approved branch; do not push "
    "solely to trigger CI for every small commit. Push and run full CI at whichever "
    "comes first: one coherent slice is complete, 5 local commits, about 400 changed "
    "lines, or the end of the work session/day or a handoff/pause. Full CI on the exact "
    "head is mandatory before merging to main and before any server update, release, or "
    "deploy; never merge or deploy on local tests alone. Run full CI immediately, "
    "without batching, for sensitive changes (security, auth, money, data or migrations, "
    "public APIs), dependencies, configuration, workflows, or infrastructure, and "
    "whenever local selection or execution is unavailable, incomplete, flaky, uncertain, "
    "or expands to all tests. Keep every local commit green on its affected tests so a "
    "red CI batch stays bisectable; if full CI is red, stop new work and fix it first."
)


mcp = CompactMCPServer(
    name="Moory",
    version="2.2.0",
    description="Deterministic self-hosted MCP worker for bounded context, guarded changes, CI inspection, and curated GitHub operations.",
    instructions=(
        "Moory executes deterministic work; the connected agent reasons and decides. Start context work with "
        "worker_context detail=summary, escalate to evidence before editing, and use full only when evidence is "
        "truncated, ambiguous, contradictory, or insufficient. For code search use worker_context operation=search "
        "(detail summary/evidence/full controls context size) or search_tracked_code; both accept regex=true for "
        "extended regular expressions, ignore_case, and path_contains. For symbol definitions use find_symbol, "
        "for usages find_references (respect exact/name-only/ambiguous confidence), and repo_map with a "
        "character budget for orientation. Read exact current file ranges before patching. "
        "Only use registered projects and approved branches. Never expose secrets, force-push, rewrite history, "
        "delete repositories, or run arbitrary shell commands. Validate changes before commit and push. "
        "Search/list results paginate with opaque next_cursor values and maximum_chars budgets; a cursor_stale "
        "error means restart from page one. Errors carry error_code/retryable/stage; outcome_unknown=true means "
        "verify state before retrying. Use review_diff and apply_change_set check_only (syntax) before applying, "
        "and inspect_ci_failure detail=summary for parsed root causes. Use affected_tests to "
        "select Python tests for a diff (reason and confidence per test; uncertainty expands, "
        "full CI stays the final gate); affected_tests_shadow compares it with full-CI failures "
        "(escapes) without affecting behavior. Sandboxed test execution, when the operator has "
        "enabled a profile and granted moory:execute, is run_tests (profile id plus test-file "
        "selectors only; never a shell command) with test_job_status/cancel_test_job; it runs "
        "offline on a snapshot with hard caps and never replaces full CI. A dirty tree that must be "
        "abandoned is recovered with discard_local_changes: preview first (check_only), then execute "
        "with its required_confirmation; untracked files need include_untracked=true. "
        + CI_BATCHING_GUIDANCE + " Code for test discoverability: prefer direct imports over "
        "dynamic/hidden loading, name tests test_foo.py for foo.py, and keep modules small and "
        "focused instead of giant central files. "
        + OPERATION_AUTHORIZATION_GUIDANCE
    ),
)


GH_API_BASE = "https://api.github.com"
GH_API_VERSION = "2022-11-28"
GH_USER_AGENT = "Moory/2.2.0"
MAX_GH_JSON_BYTES = 5_000_000
MAX_GH_LOG_ZIP_BYTES = 20_000_000
MAX_GH_LOG_TEXT_BYTES = 25_000_000
GH_LOG_REDACTIONS = [
    re.compile(r"(?i)(authorization\s*:\s*(?:bearer|token)\s+)[^\s]+"),
    re.compile(r"(?i)(MOORY_TOKEN\s*=\s*)[^\s]+"),
    re.compile(r"(?i)(GITHUB_TOKEN\s*=\s*)[^\s]+"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----.*?-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----", re.DOTALL),
]


def load_key_value_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError("Invalid GitHub App configuration")
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def redact_github_text(text: str) -> str:
    result = text
    for pattern in GH_LOG_REDACTIONS:
        if pattern.groups:
            result = pattern.sub(lambda match: match.group(1) + "[REDACTED]", result)
        else:
            result = pattern.sub("[REDACTED PRIVATE KEY]", result)
    return _mask_sensitive_text(result)[0]


def _read_limited(response: Any, maximum_bytes: int) -> bytes:
    data = response.read(maximum_bytes + 1)
    if len(data) > maximum_bytes:
        raise ValueError("GitHub response exceeded the configured size limit")
    return data


def _github_http_impl(
    path: str,
    *,
    method: str = "GET",
    token: str,
    body: dict[str, Any] | None = None,
    accept: str = "application/vnd.github+json",
    maximum_bytes: int = MAX_GH_JSON_BYTES,
) -> tuple[int, bytes, dict[str, str]]:
    if not path.startswith("/") or "\x00" in path:
        raise ValueError("Invalid GitHub API path")
    allowed_prefixes = ("/repos/", "/orgs/", "/users/", "/graphql", "/installation/", "/rate_limit")
    if not path.startswith(allowed_prefixes):
        raise ValueError("GitHub API path is not allowlisted")
    payload = None if body is None else json.dumps(body).encode("utf-8")
    headers = {
        "Accept": accept,
        "Authorization": "Bearer " + token,
        "User-Agent": GH_USER_AGENT,
        "X-GitHub-Api-Version": GH_API_VERSION,
    }
    if payload is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        GH_API_BASE + path,
        data=payload,
        method=method,
        headers=headers,
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data = _read_limited(response, maximum_bytes)
            return response.status, data, {key.lower(): value for key, value in response.headers.items()}
    except urllib.error.HTTPError as error:
        raw = error.read(200_000)
        try:
            parsed = json.loads(raw.decode("utf-8", errors="replace"))
            message = str(parsed.get("message", "GitHub API request failed"))
        except (ValueError, AttributeError):
            message = "GitHub API request failed"
        retry_after = None
        raw_retry = error.headers.get("Retry-After") if error.headers else None
        if raw_retry and str(raw_retry).isdigit():
            retry_after = int(raw_retry)
        elif error.headers and str(error.headers.get("x-ratelimit-reset", "")).isdigit():
            retry_after = max(0, int(error.headers["x-ratelimit-reset"]) - int(time.time()))
        rate_limited = error.code == 429 or (error.code == 403 and retry_after is not None)
        raise MooryError(
            "rate_limited" if rate_limited else "github_http",
            f"GitHub API HTTP {error.code}: {redact_github_text(message)[:500]}",
            retryable=rate_limited or error.code >= 500,
            status=error.code, retry_after_seconds=retry_after,
        ) from None
    except urllib.error.URLError as error:
        raise MooryError("github_unavailable", f"GitHub API connection failed: {str(error.reason)[:300]}",
                         retryable=True) from None


def _github_http(path: str, *, method: str = "GET", token: str, body: dict[str, Any] | None = None,
                 accept: str = "application/vnd.github+json", maximum_bytes: int = MAX_GH_JSON_BYTES) -> tuple[int, bytes, dict[str, str]]:
    """Measure aggregate HTTP work without recording endpoints, credentials or payloads."""
    started = time.monotonic()
    failed = False
    size = 0
    try:
        result = _github_http_impl(path, method=method, token=token, body=body, accept=accept, maximum_bytes=maximum_bytes)
        size = len(result[1])
        return result
    except Exception:
        failed = True
        raise
    finally:
        with METRICS_LOCK:
            HTTP_METRICS["calls"] += 1
            HTTP_METRICS["errors"] += int(failed)
            HTTP_METRICS["response_bytes"] += size
            HTTP_METRICS["duration_ms_total"] = round(HTTP_METRICS["duration_ms_total"] + (time.monotonic() - started) * 1000, 3)


def github_installation_token() -> tuple[str, dict[str, Any]]:
    now = int(time.time())
    with TOKEN_LOCK:
        if GH_TOKEN_CACHE["token"] and now < int(GH_TOKEN_CACHE["expires_epoch"]) - 180:
            return str(GH_TOKEN_CACHE["token"]), dict(GH_TOKEN_CACHE)

        config = load_key_value_file(GITHUB_AUTH_CONFIG)
        mode = config.get("GITHUB_AUTH_MODE", "github_app")
        if mode == "fine_grained_pat":
            token_path = Path(config.get("GITHUB_TOKEN_PATH", "")).resolve()
            allowed_path = (ROOT / "config/github-token").resolve()
            if token_path != allowed_path or not token_path.is_file():
                raise ValueError("GitHub token path is not allowlisted")
            token = token_path.read_text(encoding="utf-8").strip()
            if len(token) < 20 or any(char.isspace() for char in token):
                raise ValueError("GitHub fine-grained token is invalid")
            GH_TOKEN_CACHE.update({
                "token": token, "expires_epoch": now + 900, "expires_at": "managed by user",
                "permissions": {}, "repository_selection": "registry", "auth_mode": mode,
            })
            return token, dict(GH_TOKEN_CACHE)

        if mode != "github_app":
            raise ValueError("Unsupported GitHub authentication mode")
        required = {"GITHUB_APP_ID", "GITHUB_INSTALLATION_ID", "GITHUB_PRIVATE_KEY_PATH"}
        if not required.issubset(config):
            raise ValueError("GitHub App configuration is incomplete")
        if not config["GITHUB_APP_ID"].isdigit() or not config["GITHUB_INSTALLATION_ID"].isdigit():
            raise ValueError("GitHub App numeric identifiers are invalid")
        private_key_path = Path(config["GITHUB_PRIVATE_KEY_PATH"]).resolve()
        allowed_key = (ROOT / "config/github-app.pem").resolve()
        if private_key_path != allowed_key:
            raise ValueError("GitHub private key path is not allowlisted")
        private_key = private_key_path.read_text(encoding="utf-8")
        app_jwt = jwt.encode(
            {"iat": now - 60, "exp": now + 540, "iss": config["GITHUB_APP_ID"]},
            private_key, algorithm="RS256",
        )
        path = f"/app/installations/{config['GITHUB_INSTALLATION_ID']}/access_tokens"
        request = urllib.request.Request(
            GH_API_BASE + path, data=b"{}", method="POST",
            headers={
                "Accept": "application/vnd.github+json", "Authorization": "Bearer " + app_jwt,
                "User-Agent": GH_USER_AGENT, "X-GitHub-Api-Version": GH_API_VERSION,
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                token_data = json.loads(_read_limited(response, 200_000))
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"GitHub App authentication failed with HTTP {error.code}") from None
        token = str(token_data.get("token", "")); expires_at = str(token_data.get("expires_at", ""))
        if not token or not expires_at:
            raise RuntimeError("GitHub App returned an invalid installation token")
        try:
            expires_epoch = int(datetime.fromisoformat(expires_at.replace("Z", "+00:00")).timestamp())
        except ValueError:
            expires_epoch = now + 3000
        GH_TOKEN_CACHE.update({
            "token": token, "expires_epoch": expires_epoch, "expires_at": expires_at,
            "permissions": token_data.get("permissions", {}),
            "repository_selection": token_data.get("repository_selection", ""), "auth_mode": mode,
        })
        return token, dict(GH_TOKEN_CACHE)


def github_repo(project: ProjectName) -> str:
    config = PROJECTS.get(project)
    if config is None:
        raise ValueError("Unknown or unregistered project")
    repo = str(config.get("repo", ""))
    if repo not in {str(item["repo"]) for item in PROJECTS.values()}:
        raise ValueError("Repository is not allowlisted")
    return repo


def github_json(
    project: ProjectName,
    suffix: str,
    *,
    query: dict[str, Any] | None = None,
) -> Any:
    if (suffix and not suffix.startswith("/")) or ".." in suffix or "\x00" in suffix:
        raise ValueError("Invalid repository API path")
    repo = github_repo(project)
    path = f"/repos/{repo}{suffix}"
    if query:
        filtered = {key: value for key, value in query.items() if value not in (None, "")}
        if filtered:
            path += "?" + urllib.parse.urlencode(filtered)
    token, _ = github_installation_token()
    _, raw, _ = _github_http(path, token=token)
    return json.loads(raw.decode("utf-8")) if raw else {}



def github_write_json(
    project: ProjectName,
    suffix: str,
    *,
    method: Literal["POST", "PATCH", "PUT"],
    body: dict[str, Any],
    audit_action: str,
) -> dict[str, Any]:
    if (suffix and not suffix.startswith("/")) or ".." in suffix or "\x00" in suffix:
        raise ValueError("Invalid repository API path")
    repo = github_repo(project)
    if not audit(f"{audit_action}_preflight", project, True, "write preflight"):
        raise RuntimeError("Audit log unavailable; GitHub write blocked")
    token, _ = github_installation_token()
    status, raw, _ = _github_http(
        f"/repos/{repo}{suffix}",
        method=method,
        token=token,
        body=body,
    )
    result = json.loads(raw.decode("utf-8")) if raw else {}
    audit(audit_action, project, 200 <= status < 300, f"HTTP {status}")
    return {"status": status, "data": result}


def github_org_json(project: ProjectName, suffix: str, query: dict[str, Any] | None = None) -> Any:
    if (suffix and not suffix.startswith("/")) or ".." in suffix or "\x00" in suffix:
        raise ValueError("Invalid organization API path")
    owner = github_repo(project).split("/", 1)[0]
    path = f"/orgs/{owner}{suffix}"
    if query:
        filtered = {key: value for key, value in query.items() if value not in (None, "")}
        if filtered: path += "?" + urllib.parse.urlencode(filtered)
    token, _ = github_installation_token()
    _, raw, _ = _github_http(path, token=token)
    return json.loads(raw.decode("utf-8")) if raw else {}


def github_user_json(project: ProjectName, suffix: str, query: dict[str, Any] | None = None) -> Any:
    if (suffix and not suffix.startswith("/")) or ".." in suffix or "\x00" in suffix:
        raise ValueError("Invalid user API path")
    owner = github_repo(project).split("/", 1)[0]
    path = f"/users/{owner}{suffix}"
    if query:
        filtered = {key: value for key, value in query.items() if value not in (None, "")}
        if filtered: path += "?" + urllib.parse.urlencode(filtered)
    token, _ = github_installation_token()
    _, raw, _ = _github_http(path, token=token)
    return json.loads(raw.decode("utf-8")) if raw else {}


def github_org_write_json(project: ProjectName, suffix: str, *, body: dict[str, Any], audit_action: str) -> dict[str, Any]:
    if (suffix and not suffix.startswith("/")) or ".." in suffix or "\x00" in suffix:
        raise ValueError("Invalid organization API path")
    owner = github_repo(project).split("/", 1)[0]
    if not audit(f"{audit_action}_preflight", project, True, "write preflight"):
        raise RuntimeError("Audit log unavailable; GitHub write blocked")
    token, _ = github_installation_token()
    status, raw, _ = _github_http(f"/orgs/{owner}{suffix}", method="POST", token=token, body=body)
    result = json.loads(raw.decode("utf-8")) if raw else {}
    audit(audit_action, project, 200 <= status < 300, f"HTTP {status}")
    return {"status": status, "data": result}


def github_graphql(project: ProjectName, query: str, variables: dict[str, Any], audit_action: str = "") -> dict[str, Any]:
    github_repo(project)
    if audit_action and not audit(f"{audit_action}_preflight", project, True, "write preflight"):
        raise RuntimeError("Audit log unavailable; GitHub GraphQL write blocked")
    token, _ = github_installation_token()
    status, raw, _ = _github_http("/graphql", method="POST", token=token, body={"query": query, "variables": variables})
    data = json.loads(raw.decode("utf-8")) if raw else {}
    if data.get("errors"): raise RuntimeError("GitHub GraphQL: " + json.dumps(data["errors"])[:1000])
    if audit_action: audit(audit_action, project, 200 <= status < 300, f"HTTP {status}")
    return data.get("data", {})


def validate_digest(value: str) -> str:
    clean = value.strip().lower()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", clean):
        raise ValueError("digest must use sha256: followed by 64 hexadecimal characters")
    return clean


def validate_title(value: str, label: str = "title") -> str:
    clean = value.strip()
    if not clean or len(clean) > 256 or "\x00" in clean:
        raise ValueError(f"{label} must be 1 to 256 characters")
    if redact_github_text(clean) != clean or _contains_secret(clean):
        raise ValueError("Possible secret detected; GitHub write blocked")
    return clean


def validate_body(value: str, maximum: int = 60_000, label: str = "body") -> str:
    if "\x00" in value or len(value) > maximum:
        raise ValueError(f"{label} must be at most {maximum} characters")
    if redact_github_text(value) != value or _contains_secret(value):
        raise ValueError("Possible secret detected; GitHub write blocked")
    return value.strip()


def validate_ref(value: str, label: str = "branch") -> str:
    clean = value.strip()
    if not clean or len(clean) > 200 or not re.fullmatch(r"[A-Za-z0-9._/\-]+", clean):
        raise ValueError(f"Invalid {label}")
    if clean.startswith("/") or clean.endswith("/") or "//" in clean or ".." in clean:
        raise ValueError(f"Invalid {label}")
    return clean


def validate_tag(value: str) -> str:
    clean = value.strip()
    if not clean or len(clean) > 150 or not re.fullmatch(r"[A-Za-z0-9._/+\-]+", clean):
        raise ValueError("Invalid tag name")
    if clean.startswith("/") or clean.endswith("/") or ".." in clean:
        raise ValueError("Invalid tag name")
    return clean


def validate_labels(labels: list[str]) -> list[str]:
    if len(labels) > 20:
        raise ValueError("At most 20 labels are allowed")
    clean: list[str] = []
    for label in labels:
        value = label.strip()
        if not value or len(value) > 50 or any(ord(char) < 32 for char in value):
            raise ValueError("Invalid label")
        clean.append(value)
    return list(dict.fromkeys(clean))


def duplicate_comment(project: ProjectName, issue_number: int, body: str) -> dict[str, Any] | None:
    comments = github_json(project, f"/issues/{issue_number}/comments", query={"per_page": 100})
    normalized = body.strip()
    for item in comments:
        if str(item.get("body", "")).strip() == normalized:
            return {
                "ok": False,
                "error": "Identical comment already exists",
                "existing_comment_id": item.get("id"),
                "html_url": item.get("html_url"),
            }
    return None


def require_positive_id(value: int, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError(f"{label} must be a positive integer")
    return value


def validate_environment_name(value: str) -> str:
    clean = value.strip()
    if not clean or len(clean) > 255 or any(ord(char) < 32 for char in clean):
        raise ValueError("Environment name must be 1 to 255 printable characters")
    return clean


def validate_variable_name(value: str) -> str:
    clean = value.strip().upper()
    if not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,99}", clean):
        raise ValueError("Variable name must use 1 to 100 letters, numbers, or underscores")
    return clean


def validate_external_url(value: str, label: str) -> str:
    clean = value.strip()
    if not clean:
        return ""
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc or len(clean) > 2_000:
        raise ValueError(f"Invalid {label}")
    return clean


def quote_path_value(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def compact_user(user: Any) -> str | None:
    return user.get("login") if isinstance(user, dict) else None


def compact_labels(labels: Any) -> list[str]:
    if not isinstance(labels, list):
        return []
    return [str(item.get("name")) for item in labels if isinstance(item, dict) and item.get("name")][:30]


def compact_issue(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "number": item.get("number"),
        "title": item.get("title"),
        "state": item.get("state"),
        "state_reason": item.get("state_reason"),
        "author": compact_user(item.get("user")),
        "assignees": [compact_user(user) for user in item.get("assignees", []) if compact_user(user)],
        "labels": compact_labels(item.get("labels")),
        "comments": item.get("comments"),
        "created_at": item.get("created_at"),
        "updated_at": item.get("updated_at"),
        "closed_at": item.get("closed_at"),
        "html_url": item.get("html_url"),
    }


def compact_pull(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "number": item.get("number"),
        "title": item.get("title"),
        "state": item.get("state"),
        "draft": item.get("draft"),
        "merged": item.get("merged"),
        "mergeable": item.get("mergeable"),
        "author": compact_user(item.get("user")),
        "head": (item.get("head") or {}).get("ref"),
        "head_sha": (item.get("head") or {}).get("sha"),
        "base": (item.get("base") or {}).get("ref"),
        "comments": item.get("comments"),
        "review_comments": item.get("review_comments"),
        "commits": item.get("commits"),
        "additions": item.get("additions"),
        "deletions": item.get("deletions"),
        "changed_files": item.get("changed_files"),
        "created_at": item.get("created_at"),
        "updated_at": item.get("updated_at"),
        "merged_at": item.get("merged_at"),
        "html_url": item.get("html_url"),
    }


def compact_release(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": item.get("id"),
        "tag_name": item.get("tag_name"),
        "name": item.get("name"),
        "draft": item.get("draft"),
        "prerelease": item.get("prerelease"),
        "target_commitish": item.get("target_commitish"),
        "author": compact_user(item.get("author")),
        "created_at": item.get("created_at"),
        "published_at": item.get("published_at"),
        "html_url": item.get("html_url"),
        "assets": [
            {
                "id": asset.get("id"),
                "name": asset.get("name"),
                "size": asset.get("size"),
                "download_count": asset.get("download_count"),
                "content_type": asset.get("content_type"),
                "browser_download_url": asset.get("browser_download_url"),
                "created_at": asset.get("created_at"),
            }
            for asset in item.get("assets", [])[:50]
            if isinstance(asset, dict)
        ],
    }


def compact_run(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": item.get("id"),
        "name": item.get("name"),
        "display_title": item.get("display_title"),
        "event": item.get("event"),
        "status": item.get("status"),
        "conclusion": item.get("conclusion"),
        "workflow_id": item.get("workflow_id"),
        "run_number": item.get("run_number"),
        "run_attempt": item.get("run_attempt"),
        "head_branch": item.get("head_branch"),
        "head_sha": item.get("head_sha"),
        "actor": compact_user(item.get("actor")),
        "created_at": item.get("created_at"),
        "updated_at": item.get("updated_at"),
        "html_url": item.get("html_url"),
        "artifacts_url": item.get("artifacts_url"),
    }


def run_git(
    project: ProjectName,
    arguments: list[str],
    *,
    input_text: str | None = None,
    timeout: int = 45,
    output_limit: int = 200_000,
    network: bool = False,
    line_sink: Any = None,
    hash_output: bool = False,
) -> dict:
    """Run git streaming: stdout keeps its head, stderr its tail, counts are exact.

    ``line_sink(line, line_chars, line_truncated)`` sees every stdout line
    (prefix capped at 256 KiB); ``hash_output`` adds ``output_sha256`` over
    the full stdout bytes. Memory is bounded by the keep limits, not by
    total output size.
    """
    config = PROJECTS.get(project)
    if config is None:
        return {**_err("unknown_project", "Unknown project"), "exit_code": -1, "output": ""}

    path = config["path"]
    if not path.is_dir():
        return {**_err("project_missing", "Project directory is missing", stage="preflight"),
                "exit_code": -1, "output": ""}

    environment = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": str(ROOT),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_ATTR_NOSYSTEM": "1",
    }

    askpass_path: Path | None = None
    temporary_token_path: Path | None = None
    # Credentials are materialized only for network operations (fetch/push).
    auth_config = load_key_value_file(GITHUB_AUTH_CONFIG) if network else {}
    if auth_config.get("GITHUB_AUTH_MODE") == "fine_grained_pat":
        token_path = Path(auth_config.get("GITHUB_TOKEN_PATH", "")).resolve()
        allowed_token_path = (ROOT / "config/github-token").resolve()
        if token_path != allowed_token_path or not token_path.is_file():
            return {**_err("github_auth", "GitHub token path is not allowlisted", stage="github"), "exit_code": -1, "output": ""}
        descriptor, askpass_name = tempfile.mkstemp(prefix=".git-askpass-", dir=ROOT / "logs")
        os.close(descriptor)
        askpass_path = Path(askpass_name)
        askpass_path.write_text(
            "#!/bin/sh\ncase \"$1\" in\n  *Username*) printf '%s\\n' x-access-token;;\n  *) cat \"$MOORY_GITHUB_TOKEN_PATH\";;\nesac\n",
            encoding="utf-8",
        )
        os.chmod(askpass_path, 0o700)
        environment["GIT_ASKPASS"] = str(askpass_path)
        environment["MOORY_GITHUB_TOKEN_PATH"] = str(token_path)
    elif auth_config.get("GITHUB_AUTH_MODE") == "github_app":
        try:
            token, _ = github_installation_token()
        except (ValueError, RuntimeError, OSError) as error:
            return {**_err("github_auth", redact_github_text(str(error))[:500], stage="github"), "exit_code": -1, "output": ""}
        descriptor, token_name = tempfile.mkstemp(prefix=".git-app-token-", dir=ROOT / "logs")
        os.close(descriptor)
        temporary_token_path = Path(token_name)
        temporary_token_path.write_text(token, encoding="utf-8")
        os.chmod(temporary_token_path, 0o600)
        descriptor, askpass_name = tempfile.mkstemp(prefix=".git-askpass-", dir=ROOT / "logs")
        os.close(descriptor)
        askpass_path = Path(askpass_name)
        askpass_path.write_text(
            "#!/bin/sh\ncase \"$1\" in\n  *Username*) printf '%s\\n' x-access-token;;\n  *) cat \"$MOORY_GITHUB_TOKEN_PATH\";;\nesac\n",
            encoding="utf-8",
        )
        os.chmod(askpass_path, 0o700)
        environment["GIT_ASKPASS"] = str(askpass_path)
        environment["MOORY_GITHUB_TOKEN_PATH"] = str(temporary_token_path)

    output_limit = max(0, output_limit)
    stdout_parts: list[str] = []
    stderr_tail = ""
    counts = {"output_bytes": 0, "error_bytes": 0, "output_characters": 0,
              "error_characters": 0, "output_lines": 0}
    digest = hashlib.sha256() if hash_output else None
    timed_out = False
    cancelled = False
    returncode = -1
    try:
        proc = subprocess.Popen(
            ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=",
             "-c", "core.pager=cat", "-c", "diff.external=", "-c", "protocol.ext.allow=never",
             "-C", str(path), *arguments],
            stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=environment, shell=False, start_new_session=True,
        )

        def read_stdout() -> None:
            decoder = codecs.getincrementaldecoder("utf-8")("replace")
            kept = 0
            line_buffer = ""
            line_chars = 0
            line_truncated = False

            def emit_line() -> None:
                nonlocal line_buffer, line_chars, line_truncated
                counts["output_lines"] += 1
                if line_sink is not None:
                    line_sink(line_buffer, line_chars, line_truncated)
                line_buffer, line_chars, line_truncated = "", 0, False

            while True:
                chunk = proc.stdout.read(65_536)
                if not chunk:
                    break
                counts["output_bytes"] += len(chunk)
                if digest is not None:
                    digest.update(chunk)
                text = decoder.decode(chunk)
                counts["output_characters"] += len(text)
                if kept < output_limit:
                    piece = text[:output_limit - kept]
                    stdout_parts.append(piece)
                    kept += len(piece)
                if line_sink is not None:
                    start = 0
                    while True:
                        newline = text.find("\n", start)
                        if newline < 0:
                            segment = text[start:]
                            line_chars += len(segment)
                            room = 262_144 - len(line_buffer)
                            if room > 0:
                                line_buffer += segment[:room]
                            line_truncated = line_truncated or len(segment) > room
                            break
                        segment = text[start:newline]
                        line_chars += len(segment)
                        room = 262_144 - len(line_buffer)
                        if room > 0:
                            line_buffer += segment[:room]
                        line_truncated = line_truncated or len(segment) > room
                        emit_line()
                        start = newline + 1
            tail = decoder.decode(b"", final=True)
            if tail:
                counts["output_characters"] += len(tail)
                if kept < output_limit:
                    stdout_parts.append(tail[:output_limit - kept])
                if line_sink is not None:
                    line_chars += len(tail)
                    room = 262_144 - len(line_buffer)
                    if room > 0:
                        line_buffer += tail[:room]
                    line_truncated = line_truncated or len(tail) > room
            if line_sink is not None and line_chars:
                emit_line()

        def read_stderr() -> None:
            nonlocal stderr_tail
            decoder = codecs.getincrementaldecoder("utf-8")("replace")
            while True:
                chunk = proc.stderr.read(65_536)
                if not chunk:
                    break
                counts["error_bytes"] += len(chunk)
                text = decoder.decode(chunk)
                counts["error_characters"] += len(text)
                stderr_tail = (stderr_tail + text)[-50_000:]
            tail = decoder.decode(b"", final=True)
            if tail:
                counts["error_characters"] += len(tail)
                stderr_tail = (stderr_tail + tail)[-50_000:]

        def write_stdin() -> None:
            try:
                proc.stdin.write(input_text.encode("utf-8"))
            except (BrokenPipeError, OSError):
                pass
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

        threads = [threading.Thread(target=read_stdout, daemon=True),
                   threading.Thread(target=read_stderr, daemon=True)]
        if input_text is not None:
            threads.append(threading.Thread(target=write_stdin, daemon=True))
        try:
            for thread in threads:
                thread.start()
        except RuntimeError:
            # Thread creation failed (TasksMax): never leave the
            # git process orphaned on a full pipe.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            proc.wait()
            raise
        try:
            _deadline = time.monotonic() + timeout
            while True:
                _remaining = _deadline - time.monotonic()
                if _remaining <= 0 and not _cancel_requested():
                    raise subprocess.TimeoutExpired("git", timeout)
                try:
                    returncode = proc.wait(
                        timeout=min(0.2, max(_remaining, 0.01)))
                    break
                except subprocess.TimeoutExpired:
                    if _cancel_requested():
                        cancelled = True
                        raise
                    if time.monotonic() >= _deadline:
                        raise
        except subprocess.TimeoutExpired:
            timed_out = not cancelled
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                returncode = proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                returncode = proc.wait()
        for thread in threads:
            thread.join(timeout=5)
        for stream in (proc.stdout, proc.stderr, proc.stdin):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
    finally:
        if askpass_path is not None:
            askpass_path.unlink(missing_ok=True)
        if temporary_token_path is not None:
            temporary_token_path.unlink(missing_ok=True)

    output = "".join(stdout_parts)
    output_truncated = counts["output_characters"] > len(output)
    error_truncated = counts["error_characters"] > len(stderr_tail)
    result = {
        "ok": returncode == 0 and not timed_out and not cancelled,
        "exit_code": -1 if timed_out or cancelled else returncode,
        "output": output,
        "error": ("Cancelled" if cancelled else
                  "Command timed out" if timed_out else stderr_tail),
        "truncated": output_truncated or error_truncated,
        "output_truncated": output_truncated,
        "error_truncated": error_truncated,
        "timed_out": timed_out,
        **counts,
    }
    if digest is not None:
        result["output_sha256"] = digest.hexdigest()
    if cancelled:
        result.update({"error_code": "cancelled", "retryable": True,
                       "stage": "git"})
    if timed_out:
        mutation = bool(arguments) and arguments[0] in {"push", "commit", "merge", "fetch", "checkout", "apply", "restore", "add"}
        result.update({"error_code": "git_timeout", "retryable": False,
                       "stage": "push" if arguments[:1] == ["push"] else "commit" if arguments[:1] == ["commit"] else "git",
                       **({"outcome_unknown": True} if mutation else {})})
    elif returncode != 0:
        result.update({"error_code": "git_failed", "retryable": False, "stage": "git"})
    return result

def audit(action: str, project: str, ok: bool, detail: str = "") -> bool:
    identity = CURRENT_IDENTITY.get()
    record = {
        "time": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "project": project,
        "ok": ok,
        "detail": _mask_sensitive_text(detail)[0][:300],
        "agent_id": identity.agent_id if identity else "",
        "auth_method": identity.auth_method if identity else "",
        "token_id": identity.token_id if identity else "",
        "client_id": identity.client_id if identity else "",
        "ip": identity.ip if identity else "",
    }
    try:
        with AUDIT_LOCK, AUDIT_LOG.open("a", encoding="utf-8") as file:
            file.write(json.dumps(record, ensure_ascii=False) + "\n")
            file.flush()
            os.fsync(file.fileno())
        return True
    except OSError:
        return False


def current_branch(project: ProjectName) -> tuple[bool, str]:
    result = run_git(project, ["branch", "--show-current"])
    if not result["ok"]:
        return False, result["error"] or "Could not read current branch"
    return True, result["output"].strip()


def branch_pattern_matches(pattern: str, branch: str) -> bool:
    """Match a branch against an exact name or a simple wildcard pattern."""
    expression = "".join(".*" if part == "*" else re.escape(part) for part in re.split(r"(\*)", pattern))
    return bool(re.fullmatch(expression, branch))


def writable_branches(project: ProjectName) -> list[str]:
    """Return every branch pattern that may be written for this project."""
    config = PROJECTS.get(project) or {}
    patterns = config.get("write_branches") or ([str(config["branch"])] if config.get("branch") else [])
    return [str(pattern) for pattern in patterns]


def branch_write_allowed(project: ProjectName, branch: str) -> bool:
    """Check a branch name against the project's writable patterns."""
    if not branch:
        return False
    return any(branch_pattern_matches(pattern, branch) for pattern in writable_branches(project))


def guard_project(
    project: ProjectName,
    *,
    require_clean: bool,
) -> tuple[bool, str]:
    config = PROJECTS.get(project)
    if config is None:
        return False, "Unknown project"

    ok, branch = current_branch(project)
    if not ok:
        return False, branch
    if not branch_write_allowed(project, branch):
        return False, f"Blocked branch: {branch}; allowed: {', '.join(writable_branches(project))}"

    if require_clean:
        status = run_git(project, ["status", "--porcelain"])
        if not status["ok"]:
            return False, status["error"] or "Could not read status"
        if status["output"].strip():
            return False, "Working tree must be clean"

    return True, branch


def is_sensitive_path(path: str) -> bool:
    normalized = path.replace("\\", "/").strip().strip('"').lower()
    parts = [part for part in normalized.split("/") if part]
    name = parts[-1] if parts else ""
    if any(part in SENSITIVE_NAMES or part.startswith(".env") for part in parts):
        return True
    return any(name.endswith(suffix) for suffix in SENSITIVE_SUFFIXES)


def safe_search_candidate(project: ProjectName, path: str) -> Path | None:
    """Resolve one search result without exposing sensitive files or symlinks."""
    config = PROJECTS.get(project)
    if config is None or not path or "\x00" in path or Path(path).is_absolute():
        return None
    if is_sensitive_path(path):
        return None
    root = config["path"].resolve()
    unresolved = root / path
    if unresolved.is_symlink():
        return None
    candidate = unresolved.resolve()
    if root not in candidate.parents or not candidate.is_file():
        return None
    relative = candidate.relative_to(root).as_posix()
    if is_sensitive_path(relative) or candidate.stat().st_size > 1_000_000:
        return None
    return candidate


def changed_paths(project: ProjectName) -> list[str]:
    """Changed paths via NUL-separated porcelain (spaces/unicode safe; renames give both paths)."""
    result = run_git(project, ["status", "--porcelain=v1", "-z", "--untracked-files=all"], output_limit=2_000_000)
    if not result["ok"]:
        return []
    fields = result["output"].split("\x00")
    paths: list[str] = []
    index = 0
    while index < len(fields):
        entry = fields[index]
        index += 1
        if len(entry) < 4:
            continue
        status, path = entry[:2], entry[3:]
        paths.append(path)
        if ("R" in status or "C" in status) and index < len(fields):
            paths.append(fields[index])
            index += 1
    return list(dict.fromkeys(paths))

@mcp.tool()
def list_projects() -> dict:
    """List only the registered and approved projects."""
    return {
        name: {
            "path": str(config["path"]),
            "allowed_branch": config["branch"],
            "write_branches": list(config.get("write_branches") or [config["branch"]]),
            # Ids/enabled/caps only; argv and env stay operator-side.
            "test_profiles": profile_summary(config.get("test_profiles") or {}),
        }
        for name, config in PROJECTS.items()
        if CURRENT_IDENTITY.get() is None or CURRENT_IDENTITY.get().project_allowed(name)
    }


@mcp.tool()
def git_status(project: ProjectName) -> dict:
    """Show the current branch and working-tree status."""
    return run_git(project, ["status", "--short", "--branch"])


READ_REF_PATTERN = re.compile(r"^[A-Za-z0-9._/-]{1,120}$")


def resolve_read_ref(project: ProjectName, ref: str) -> tuple[bool, str]:
    """Resolve any branch, tag, or commit for read-only access."""
    if not ref:
        return True, ""
    if ref.startswith("-") or ".." in ref or not READ_REF_PATTERN.match(ref):
        return False, "Ref must be a simple branch, tag, or commit name"
    resolved = run_git(project, ["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"])
    if not resolved["ok"] or not resolved["output"].strip():
        return False, f"Unknown ref: {ref}"
    return True, resolved["output"].strip()


@mcp.tool()
def list_branches(project: ProjectName, contains: str = "", limit: int = 100) -> dict:
    """List local and remote branches so any branch can be inspected read-only."""
    config = PROJECTS.get(project)
    if config is None:
        return _err("unknown_project", "Unknown project")
    result = run_git(
        project,
        ["for-each-ref", "--sort=-committerdate", "--format=%(refname:short)|%(committerdate:iso8601)|%(objectname:short)|%(contents:subject)", "refs/heads", "refs/remotes/origin"],
        output_limit=1_000_000,
    )
    if not result["ok"]:
        return result
    query = contains.lower().strip()
    safe_limit = max(1, min(limit, 300))
    branches = [line for line in result["output"].splitlines() if line and (not query or query in line.lower())]
    ok, checked_out = current_branch(project)
    return {
        "ok": True,
        "project": project,
        "checked_out": checked_out if ok else "",
        "write_allowed_branch": str(config["branch"]),
        "branches": branches[:safe_limit],
        "total_branches": len(branches),
        "truncated": len(branches) > safe_limit,
        "next_recommended_action": "Pass ref=<branch> to read tools to inspect a branch without checking it out.",
    }


@mcp.tool()
def recent_commits(project: ProjectName, limit: int = 10, ref: str = "") -> dict:
    """Show 1 through 20 recent commits on the checked-out branch or any ref."""
    safe_limit = max(1, min(limit, 20))
    ref_ok, resolved_ref = resolve_read_ref(project, ref)
    if not ref_ok:
        return _err("invalid_argument", resolved_ref)
    return run_git(
        project,
        [
            "log",
            f"-{safe_limit}",
            "--date=iso",
            "--pretty=format:%h | %ad | %an | %s",
            *([resolved_ref] if resolved_ref else []),
        ],
    )


@mcp.tool()
def git_diff(project: ProjectName, staged: bool = False, ref: str = "", compare_to: str = "", maximum_chars: int = 60_000) -> dict:
    """Diff the working tree or two refs; sensitive paths omitted, output budgeted (max 200000)."""
    base = ["diff", "--no-ext-diff", "--no-textconv"]
    if staged:
        base.append("--cached")
    for candidate in (ref, compare_to):
        if candidate:
            ref_ok, resolved_ref = resolve_read_ref(project, candidate)
            if not ref_ok:
                return _err("invalid_argument", resolved_ref)
            base.append(resolved_ref)
    names = run_git(project, [*base, "--name-status", "-z"], output_limit=1_000_000)
    if not names.get("ok"):
        return names
    fields = [field for field in names["output"].split("\x00") if field]
    safe_paths: list[str] = []
    filtered = 0
    index = 0
    while index < len(fields):
        status = fields[index]
        count = 2 if status[:1] in {"R", "C"} else 1
        paths = fields[index + 1:index + 1 + count]
        index += 1 + count
        if any(is_sensitive_path(path) for path in paths):
            filtered += 1
        else:
            safe_paths.extend(paths)
    if not safe_paths:
        return {"ok": True, "exit_code": 0, "output": "", "error": "", "truncated": False,
                "output_characters": 0, "error_characters": 0,
                "filtered_sensitive_files": filtered}
    budget = max(1, min(maximum_chars, 200_000))
    result = run_git(project, [*base, "--", *dict.fromkeys(safe_paths)], output_limit=budget)
    result["filtered_sensitive_files"] = filtered
    result["maximum_chars"] = budget
    result["returned_chars"] = len(result.get("output", ""))
    result["budget_truncated"] = bool(result.get("output_truncated"))
    return result


@mcp.tool()
def list_tracked_files(
    project: ProjectName,
    contains: str = "",
    limit: int = 200,
    ref: str = "",
    cursor: str = "",
) -> dict:
    """List tracked files (sensitive paths omitted) with exact totals and cursor pagination."""
    ref_ok, resolved_ref = resolve_read_ref(project, ref)
    if not ref_ok:
        return _err("invalid_argument", resolved_ref)
    safe_limit = max(1, min(limit, 500))
    query_text = contains.lower().strip()
    fingerprint = _repo_fingerprint(project, resolved_ref, content=False)
    query = _query_fingerprint({"tool": "list_tracked_files", "project": project,
                                "contains": query_text, "ref": resolved_ref})
    offset, error = _decode_cursor(cursor, "list_tracked_files", project, fingerprint, query)
    if error:
        return error
    arguments = ["ls-tree", "-r", "--name-only", "-z", resolved_ref] if resolved_ref else ["ls-files", "-z"]
    files: list[str] = []
    total = 0
    filtered = 0

    def sink(raw: str, _chars: int, _truncated: bool) -> None:
        nonlocal total, filtered
        for line in raw.split("\x00"):
            if not line:
                continue
            if query_text and query_text not in line.lower():
                continue
            if is_sensitive_path(line):
                filtered += 1
                continue
            if offset <= total < offset + safe_limit:
                files.append(line)
            total += 1

    result = run_git(project, arguments, output_limit=0, line_sink=sink)
    if not result["ok"]:
        return result
    if offset > total:
        return _err("cursor_invalid", "Cursor offset is beyond the result set; restart without cursor", stage="pagination")
    next_offset = offset + len(files)
    result["output"] = "\n".join(files)
    result["total_files"] = total
    result["filtered_sensitive_files"] = filtered
    result["offset"] = offset
    result["returned_chars"] = len(result["output"])
    result["truncated"] = next_offset < total
    result["next_cursor"] = (_encode_cursor("list_tracked_files", project, next_offset, fingerprint, query)
                             if next_offset < total else None)
    return result

def _tracked_file_bytes(project: ProjectName, path: str, ref: str, _preverified: Any = None) -> tuple[bytes, str, str]:
    config = PROJECTS.get(project)
    if config is None:
        raise ValueError("Unknown project")
    if not path or "\x00" in path or Path(path).is_absolute() or ".." in Path(path).parts or ".git" in Path(path).parts:
        raise ValueError("Invalid relative path")
    if is_sensitive_path(path):
        raise ValueError("Sensitive path is blocked")
    ref_ok, resolved_ref = resolve_read_ref(project, ref)
    if not ref_ok:
        raise ValueError(resolved_ref)
    root = config["path"].resolve()
    if resolved_ref:
        if isinstance(_preverified, dict) and path in _preverified:
            mode, kind, oid = _preverified[path]
        else:
            entry = run_git(project, ["ls-tree", "-z", resolved_ref, "--",
                                      f":(literal){path}"])
            fields = entry.get("output", "").rstrip("\x00").split("\t", 1)
            if not entry.get("ok") or len(fields) != 2 or fields[1] != path:
                raise ValueError("File is not tracked on that ref")
            mode, kind, oid = fields[0].split()
        if kind != "blob" or mode == "120000" or not re.fullmatch(r"[0-9a-f]{40,64}", oid):
            raise ValueError("Symbolic links are not readable")
        size = run_git(project, ["cat-file", "-s", oid])
        if not size.get("ok") or int(size["output"].strip()) > 1_000_000:
            raise ValueError("File is too large")
        # A verified blob object, not a path or command supplied by the caller.
        blob = subprocess.run(
            ["git", "-C", str(root), "cat-file", "blob", oid],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=15, check=False, shell=False,
        )
        if blob.returncode or len(blob.stdout) > 1_000_000:
            raise ValueError("File could not be read on that ref")
        return blob.stdout, resolved_ref, oid
    candidate = root / path
    if any(part.is_symlink() for part in [candidate, *candidate.parents] if part != root and root in part.parents):
        raise ValueError("Symbolic links are not readable")
    candidate = candidate.resolve()
    if root not in candidate.parents:
        raise ValueError("Path traversal is blocked")
    if isinstance(_preverified, (set, frozenset)):
        # Batch-verified by _preverify_tracked (search previews):
        # one ls-files for every candidate instead of one per file.
        if path not in _preverified:
            raise ValueError("File is not tracked or does not exist")
    else:
        tracked = run_git(project, ["ls-files", "--error-unmatch", "--",
                                    f":(literal){path}"])
        if not tracked.get("ok"):
            raise ValueError("File is not tracked or does not exist")
    if not candidate.is_file():
        raise ValueError("File is not tracked or does not exist")
    if candidate.stat().st_size > 1_000_000:
        raise ValueError("File is too large")
    data = candidate.read_bytes()
    if len(data) > 1_000_000:
        raise ValueError("File is too large")
    return data, "", ""


@mcp.tool()
def read_tracked_file(
    project: ProjectName,
    path: str,
    start_line: int = 1,
    maximum_lines: int = 400,
    ref: str = "",
    start_column: int = 0,
    maximum_chars: int = 20_000,
    expected_sha256: str = "",
) -> dict:
    """Read exact UTF-8 content with a SHA-256 identity and resumable line/column cursor."""
    try:
        data, resolved_ref, oid = _tracked_file_bytes(project, path, ref)
        digest = hashlib.sha256(data).hexdigest()
        if expected_sha256 and digest != expected_sha256:
            return _err("source_changed", "Source changed; restart the read", stage="identity", sha256=digest)
        text, redaction_spans = _mask_sensitive_text_cached(data.decode("utf-8"))
        lines = text.splitlines(keepends=True)
        if start_line < 1 or start_column < 0 or start_line > max(1, len(lines) + 1):
            raise ValueError("Invalid read cursor")
        index = start_line - 1
        if start_column and (index >= len(lines) or start_column >= len(lines[index])):
            raise ValueError("Invalid read column")
        selected = "".join(lines[index:index + max(1, min(maximum_lines, 500))])[start_column:]
        content = selected[:max(1, min(maximum_chars, 50_000))]
        position = start_column + len(content)
        next_index = index
        while next_index < len(lines) and position >= len(lines[next_index]):
            position -= len(lines[next_index])
            next_index += 1
        more = next_index < len(lines)
        return {
            "ok": True, "path": path, "ref": ref, "resolved_ref": resolved_ref or None,
            "blob_sha": oid or None, "sha256": digest, "size_bytes": len(data),
            "start_line": start_line, "start_column": start_column,
            "end_line": next_index + (1 if position else 0), "total_lines": len(lines),
            "content": content, "truncated": more,
            "redacted": bool(redaction_spans),
            **({"redaction_count": len(redaction_spans), "redaction_spans": redaction_spans[:32],
                "redactions_truncated": len(redaction_spans) > 32, "sha256_scope": "original_file_bytes",
                "content_scope": "credential-masked text; character offsets preserved"} if redaction_spans else {}),
            "next_cursor": {"start_line": next_index + 1, "start_column": position, "expected_sha256": digest} if more else None,
        }
    except (ValueError, OSError, UnicodeError, subprocess.TimeoutExpired) as error:
        return {"ok": False, "path": path, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def read_tracked_files(project: ProjectName, requests: list[dict[str, Any]], ref: str = "", maximum_chars: int = 40_000) -> dict:
    """Read up to eight exact file ranges in one call; every range keeps its own identity and cursor."""
    if not 1 <= len(requests) <= 8:
        return _err("invalid_argument", "Request between one and eight file ranges")
    budget = max(1, min(maximum_chars, 80_000))
    results = []
    allowed = {"path", "start_line", "maximum_lines", "start_column", "maximum_chars", "expected_sha256"}
    if ref:
        ref_ok, resolved_ref = resolve_read_ref(project, ref)
        if not ref_ok:
            return _err("invalid_argument", resolved_ref)
        ref = resolved_ref
    if True:
        for request in requests:
            if set(request) - allowed or not isinstance(request.get("path"), str):
                return _err("invalid_argument", "Invalid file-range request")
            if any(type(request[k]) is not int for k in ("start_line", "maximum_lines", "start_column", "maximum_chars") if k in request):
                return _err("invalid_argument", "Range sizes and cursors must be integers")
            if "expected_sha256" in request and not isinstance(request["expected_sha256"], str):
                return _err("invalid_argument", "Invalid source identity", stage="identity")
            if budget <= 0:
                results.append({"ok": False, "path": request["path"], "error": "Batch character budget exhausted; request this range separately"})
                continue
            options = {**request, "maximum_chars": min(budget, max(1, request.get("maximum_chars", 20_000)))}
            result = read_tracked_file(project, ref=ref, **options)
            results.append(result)
            budget -= len(result.get("content", ""))
    return {"ok": all(r.get("ok") for r in results), "results": results,
            "partial": any(not r.get("ok") for r in results),
            "truncated": any(r.get("truncated") or not r.get("ok") for r in results)}


def _preverify_tracked(project, paths, ref):
    """One git call verifying every candidate path (was one ls-files
    per previewed file). Returns a set of tracked paths for the
    worktree, or {path: (mode, kind, oid)} for a ref."""
    unique = sorted({p for p in paths if p and not is_sensitive_path(p)})
    if not unique:
        return {} if ref else set()
    # Paths are data, not pathspecs: one tracked file named like
    # ":(badmagic)x.txt" made git exit 128 and poisoned the whole
    # batch (every preview unavailable, cursor consumed them).
    literal = [f":(literal){p}" for p in unique]
    # Size the output cap to the candidates so long paths cannot
    # silently truncate tail entries out of the verified set.
    limit = max(200_000, sum(len(p) + 64 for p in unique))
    if ref:
        result = run_git(project, ["ls-tree", "-z", ref, "--", *literal],
                         output_limit=limit)
        if not result.get("ok") or result.get("output_truncated"):
            return None  # caller falls back to per-file checks
        verified = {}
        for line in result.get("output", "").split("\x00"):
            fields = line.split("\t", 1)
            if len(fields) == 2:
                parts = fields[0].split()
                if len(parts) == 3:
                    verified[fields[1]] = tuple(parts)
        return verified
    result = run_git(project, ["ls-files", "-z", "--", *literal],
                     output_limit=limit)
    if not result.get("ok") or result.get("output_truncated"):
        return None  # caller falls back to per-file checks
    return {p for p in result.get("output", "").split("\x00") if p}


def _masked_search_source(project, path, ref, cache):
    """Mask the complete bounded source before extracting any search snippet."""
    key = (path, ref)
    if key not in cache:
        data, _, _ = _tracked_file_bytes(project, path, ref, _preverified=cache.get("__preverified__"))
        text, spans = _mask_sensitive_text_cached(data.decode("utf-8"))
        value = (text.splitlines(), hashlib.sha256(data).hexdigest(), bool(spans))
        # Bound per-call retained source text (4 files), even for
        # searches spanning many files. Never evict the batch
        # preverification entry: losing it silently restored the
        # per-file git calls after the third previewed file.
        file_keys = [k for k in cache if k != "__preverified__"]
        while len(file_keys) >= 4:
            cache.pop(file_keys.pop(0))
        cache[key] = value
    return cache[key]


def _search_grep_args(text: str, regex: bool, ignore_case: bool) -> list[str]:
    """Build bounded git-grep arguments for fixed-text or extended-regex search."""
    args = ["grep", "-z", "-n", "-I"]
    if ignore_case:
        args.append("-i")
    args.append("-E" if regex else "--fixed-strings")
    args.extend(["-e", text])
    return args


def _parse_grep_sink(raw: str, resolved_ref: str = "") -> tuple[str, int] | None:
    """Parse one `git grep -z` record: path NUL line NUL content.

    Without -z git quotes non-ASCII/tab paths and a colon in the
    filename is misparsed as the line separator.
    """
    if resolved_ref:
        raw = raw.removeprefix(resolved_ref + ":")
    parts = raw.split("\x00", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        return None
    return parts[0], int(parts[1])


def _valid_path_contains(path_contains: str) -> bool:
    return len(path_contains) <= 200 and "\n" not in path_contains and "\r" not in path_contains


def _query_fingerprint(payload: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _encode_cursor(tool: str, project: str, offset: int, fingerprint: str, query: str) -> str:
    raw = json.dumps({"v": 1, "tool": tool, "project": project, "off": offset,
                      "fp": fingerprint, "q": query}, sort_keys=True, separators=(",", ":")).encode()
    return "v1." + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _decode_cursor(cursor: str, tool: str, project: str, fingerprint: str, query: str) -> tuple[int, dict | None]:
    """Return (offset, error). A cursor is not a capability; it is revalidated live."""
    if not cursor:
        return 0, None
    try:
        if not cursor.startswith("v1.") or len(cursor) > 2000:
            raise ValueError
        raw = base64.urlsafe_b64decode(cursor[3:] + "=" * (-len(cursor[3:]) % 4))
        payload = json.loads(raw.decode())
        if not isinstance(payload, dict) or payload.get("v") != 1:
            raise ValueError
        offset = payload["off"]
        if type(offset) is not int or offset < 0:
            raise ValueError
    except (ValueError, KeyError, UnicodeError):
        return 0, _err("cursor_invalid", "Invalid pagination cursor; restart without cursor", stage="pagination")
    if payload.get("tool") != tool or payload.get("project") != project or payload.get("q") != query:
        return 0, _err("cursor_mismatch", "Cursor does not match this query; restart without cursor", stage="pagination")
    if payload.get("fp") != fingerprint:
        return 0, _err("cursor_stale", "Repository changed during pagination; restart without cursor", stage="pagination")
    return offset, None


def _repo_fingerprint(project: ProjectName, resolved_ref: str = "", *, content: bool = True) -> str:
    """Fingerprint the exact result set: tree for refs, HEAD+index+dirty diff for worktree.

    Worktree path uses one `status --porcelain=v2` call (branch OID
    plus per-entry HEAD/index OIDs) instead of rev-parse + ls-files
    + status; the binary diff hash is added only when unstaged
    changes exist, since v2 does not hash worktree content.
    """
    parts: list[str] = []
    if resolved_ref:
        parts.append(resolved_ref)
        listed = run_git(project, ["ls-tree", "-r", resolved_ref], output_limit=0, hash_output=True)
        parts.append(listed.get("output_sha256", ""))
    elif not content:
        head = run_git(project, ["rev-parse", "HEAD"], output_limit=200)
        parts.append(head.get("output", "").strip())
        listed = run_git(project, ["ls-files"], output_limit=0, hash_output=True)
        parts.append(listed.get("output_sha256", ""))
    else:
        unstaged = []

        def _sink(line, _chars, _truncated):
            # Porcelain v2: "1 XY ...", "2 XY ...", "u XY ...";
            # Y is the worktree status ('.' = unchanged).
            if len(line) > 3 and line[0] in "12u" and line[1] == " " \
                    and line[3] != ".":
                unstaged.append(1)

        # No --branch: upstream/ahead-behind lines made a plain
        # fetch (or checkout of another branch at the same commit)
        # stale every cursor although the result set is identical.
        head = run_git(project, ["rev-parse", "HEAD"], output_limit=200)
        parts.append(head.get("output", "").strip())
        status = run_git(project, ["status", "--porcelain=v2",
                                   "--untracked-files=no"],
                         output_limit=0, hash_output=True, line_sink=_sink)
        parts.append(status.get("output_sha256", ""))
        if unstaged:
            diff = run_git(project, ["diff", "--binary"], output_limit=0, hash_output=True)
            parts.append(diff.get("output_sha256", ""))
    return hashlib.sha256("\x00".join(parts).encode()).hexdigest()

@mcp.tool()
def search_tracked_code(
    project: ProjectName,
    text: str,
    maximum_results: int = 50,
    ref: str = "",
    regex: bool = False,
    ignore_case: bool = False,
    path_contains: str = "",
    cursor: str = "",
    maximum_chars: int = 0,
) -> dict:
    """Search tracked files by fixed text or, with regex=true, extended regular expression.

    Optional ignore_case and path_contains narrow results. Exact totals and
    cursor pagination: pass next_cursor back unchanged; a stale cursor
    (repository changed) fails explicitly. maximum_chars budgets the page.
    For context use worker_context operation=search (summary/evidence/full).
    """
    if not text or len(text) > 200 or "\n" in text or "\r" in text:
        return _err("invalid_argument", "Search text must be 1 to 200 characters")
    if not _valid_path_contains(path_contains):
        return _err("invalid_argument", "path_contains must be at most 200 characters without newlines")
    safe_limit = max(1, min(maximum_results, 100))
    budget = max(1, min(maximum_chars or 30_000, 120_000))
    ref_ok, resolved_ref = resolve_read_ref(project, ref)
    if not ref_ok:
        return _err("invalid_argument", resolved_ref)
    fingerprint = _repo_fingerprint(project, resolved_ref)
    query = _query_fingerprint({"tool": "search_tracked_code", "project": project, "text": text,
                                "regex": regex, "ignore_case": ignore_case,
                                "path_contains": path_contains, "ref": resolved_ref})
    offset, error = _decode_cursor(cursor, "search_tracked_code", project, fingerprint, query)
    if error:
        return error
    args = _search_grep_args(text, regex, ignore_case)
    if resolved_ref:
        args.append(resolved_ref)
    candidates: list[tuple[str, int]] = []
    total = 0
    filtered = 0

    def sink(raw: str, _chars: int, _truncated: bool) -> None:
        nonlocal total, filtered
        parsed = _parse_grep_sink(raw, resolved_ref)
        if parsed is None or is_sensitive_path(parsed[0]):
            filtered += 1
            return
        if path_contains and path_contains not in parsed[0]:
            return
        if offset <= total < offset + safe_limit:
            candidates.append(parsed)
        total += 1

    result = run_git(project, args, output_limit=0, line_sink=sink)
    if regex and result["exit_code"] not in (0, 1):
        return _err("invalid_regex", "Invalid regular expression")
    if result["exit_code"] not in (0, 1):
        return result
    if offset > total:
        return _err("cursor_invalid", "Cursor offset is beyond the result set; restart without cursor", stage="pagination")
    rendered: list[str] = []
    unavailable = 0
    preview_truncated = False
    redacted = False
    returned_chars = 0
    consumed = 0
    source_cache: dict = {
        "__preverified__": _preverify_tracked(
            project, [path for path, _ in candidates], resolved_ref)}
    for path, number in candidates:
        if _cancel_requested():
            return _err("cancelled", "Cancelled", retryable=True,
                        stage="search")
        try:
            lines, _digest, masked = _masked_search_source(project, path, resolved_ref, source_cache)
            preview = lines[number - 1]
        except (ValueError, OSError, UnicodeError, IndexError):
            unavailable += 1
            consumed += 1
            continue
        item = f"{path}:{number}:{preview[:2000]}"
        if rendered and returned_chars + len(item) > budget:
            break
        preview_truncated |= len(preview) > 2000
        redacted |= masked
        rendered.append(item)
        returned_chars += len(item)
        consumed += 1
    next_offset = offset + consumed
    budget_truncated = consumed < len(candidates)
    common = {"search_mode": "regex" if regex else "fixed", "ignore_case": ignore_case,
              "path_contains": path_contains, "total_safe_matches": total,
              "filtered_sensitive_matches": filtered, "unavailable_matches": unavailable,
              "preview_truncated": preview_truncated, "redacted": redacted,
              "offset": offset, "maximum_chars": budget, "returned_chars": returned_chars,
              "budget_truncated": budget_truncated,
              "truncated": next_offset < total or preview_truncated or bool(unavailable),
              "next_cursor": (_encode_cursor("search_tracked_code", project, next_offset, fingerprint, query)
                              if next_offset < total else None)}
    if resolved_ref:
        return {"ok": True, "ref": ref, "resolved_ref": resolved_ref, "matches": rendered, **common}
    result.update(common)
    result["ok"] = True
    result["exit_code"] = 0
    result["error"] = ""
    result["output"] = "\n".join(rendered)
    return result

@mcp.tool()
def moory_capabilities() -> dict:
    """Explain Moory's worker role, context levels, safety rules, and recommended change workflow."""
    return {
        "ok": True,
        "role": "Moory executes deterministic work; the connected agent reasons, decides, and reviews.",
        "operation_authorization": OPERATION_AUTHORIZATION_GUIDANCE,
        "context_levels": {
            "summary": "Use first for orientation; never edit from summary alone.",
            "evidence": "Use for source lines, errors, and facts before deciding a change.",
            "full": "Use only when evidence is truncated, ambiguous, contradictory, or insufficient.",
        },
        "search": {
            "worker_context": "operation=search with detail=summary (match line), evidence (3 lines around), or full (12 lines around)",
            "search_tracked_code": "flat match list without surrounding context",
            "options": "both accept regex=true (extended regular expression), ignore_case, and path_contains",
        },
        "symbols": {
            "find_symbol": "repo-wide definitions (Python AST exact; Kotlin/Java approximate); homonyms all returned",
            "find_references": "Python references with exact/name-only/ambiguous confidence; never rename based on name-only/ambiguous alone",
            "repo_map": "budgeted file/symbol map with focus ranking; orientation only, read exact ranges before editing",
            "code_outline": "one file structure; Python exact, Kotlin/Java approximate regex",
        },
        "review": "review_diff gives deterministic block/warn findings; apply_change_set check_only also syntax-checks patched .py/.json/.toml without applying. Warnings never block; block findings and syntax errors do.",
        "affected_tests": "read-only Python test selection for base..head, explicit changed_paths, or working tree vs HEAD; AST import graph union of base/head plus name mapping, string/path references and conftest subtrees; conftest/config/lockfile/workflow/unknown data/dynamic loaders expand, over 70% becomes all; every test has a reason path and confidence, maximum_chars budgets output; full CI remains the final gate; affected_tests_shadow records escapes vs full CI without affecting behavior",
        "pagination": "search_tracked_code, worker_context search and list_tracked_files return exact totals plus next_cursor; pass cursor back unchanged. cursor_stale means the tree changed: restart from page one. maximum_chars caps response size; budget_truncated discloses cuts.",
        "errors": "Failures carry error_code, retryable and stage beside the legacy error text. outcome_unknown=true (e.g. git_timeout on a mutation) means verify current state before retrying.",
        "ci": "inspect_ci_failure detail=summary returns up to 3 parsed root causes (pytest/Gradle/Kotlin) with evidence_request offsets; detail=evidence/full keep grouped logs and the full-log cursor.",
        "commit_guards": "commit_changes accepts expected_head and subset paths; a moved HEAD or pre-staged work outside the paths is refused.",
        "discard": "discard_local_changes previews tracked staged/unstaged changes (check_only=true default) and only executes with the preview-bound required_confirmation, so unseen changes are never discarded. Untracked files are kept unless include_untracked=true; sensitive untracked and ignored files are never deleted; branches/commits are untouched (no reset).",
        "core_tools": sorted(CORE_TOOLS),
        "rules": [
            "Check find_references excluded counts and confidence before renaming or deleting a symbol.",
            "Read the exact latest target range before generating a patch; use read_tracked_files to batch ranges.",
            "Use returned SHA-256 identities for continued reads and guarded change sets; never ignore source-changed errors.",
            "Every bounded result must disclose truncation and available escape hatches.",
            "Keep granular read tools available even when composite tools are used.",
        ],
        "change_workflow": [
            "sync and confirm a clean approved branch",
            "start with summary context",
            "escalate to evidence and read exact target lines",
            "dry-run and apply a bounded patch",
            "validate and review the diff",
            "for each small Python change, select affected tests with affected_tests, run them locally with run_tests when moory:execute and an enabled profile are available, and commit locally; do not push solely to trigger CI for every small commit",
            "push and run full CI when one coherent slice is complete, at 5 local commits, about 400 changed lines, or the end of the work session/day or a handoff/pause, whichever comes first; inspect CI and fix red before new work",
        ],
        "ci_policy": CI_BATCHING_GUIDANCE,
        "test_discoverability": (
            "Code so affected tests stay findable: prefer direct imports over dynamic/hidden "
            "loading, name tests test_foo.py for foo.py, and keep modules small and focused "
            "instead of giant central files."
        ),
        "test_execution": "run_tests/test_job_status/cancel_test_job require the separate moory:execute scope and an operator-enabled profile (see list_projects test_profiles); the agent sends only profile_id and Python test-file selectors, execution is offline on a read-only snapshot in a systemd sandbox (operator-allocated CPU/RAM, default 1 core/1024MB, minimum 0.25 core/256MB, maximum server capacity; 5 minutes, one job server-wide), results parse unittest output with up to 3 root causes at summary/evidence/full detail, and full CI remains the final gate. Disabled by default.",
        "heavy_work": "Use GitHub Actions for APKs, binaries, emulators, matrices, and long tests; sandboxed run_tests is only for the enabled python-unit profile.",
    }


@mcp.tool()
def code_outline(project: ProjectName, path: str, ref: str = "", offset: int = 0, limit: int = 50, expected_sha256: str = "") -> dict:
    """Read class/function structure without importing code; Python AST is exact, Kotlin/Java approximate regex."""
    try:
        language = SYMBOL_LANGUAGES.get(Path(path).suffix.lower())
        if language is None:
            return _err("invalid_argument", "Only Python, Kotlin and Java outlines are supported")
        if offset < 0 or limit < 1 or limit > 200:
            return _err("invalid_argument", "Invalid outline cursor or limit")
        data, resolved, blob = _tracked_file_bytes(project, path, ref)
        digest = hashlib.sha256(data).hexdigest()
        if expected_sha256 and expected_sha256 != digest:
            return _err("source_changed", "Source changed; restart the outline", stage="identity", sha256=digest)
        if language != "python":
            symbols = _parse_jvm_symbols(data.decode("utf-8", "replace"), language)["defs"]
            selected = symbols[offset:offset + limit]
            more = offset + len(selected) < len(symbols)
            return {"ok": True, "path": path, "sha256": digest, "resolved_ref": resolved or None,
                    "blob_sha": blob or None, "language": language, "approximate": True,
                    "representation": "approximate regex outline; multiline/generic declarations may be missed; not edit evidence",
                    "symbols": selected, "total_symbols": len(symbols), "truncated": more,
                    "next_cursor": {"offset": offset + len(selected), "expected_sha256": digest} if more else None}
        tree = ast.parse(data.decode("utf-8"), filename=path)
        symbols = []
        def visit(node: ast.AST, parent: str = "") -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    qualified = f"{parent}.{child.name}" if parent else child.name
                    symbol = {"name": child.name, "qualified_name": qualified,
                              "kind": "class" if isinstance(child, ast.ClassDef) else "async_function" if isinstance(child, ast.AsyncFunctionDef) else "function",
                              "start_line": min([child.lineno] + [d.lineno for d in child.decorator_list]), "end_line": child.end_lineno}
                    if not isinstance(child, ast.ClassDef):
                        symbol["parameters"] = [a.arg for a in child.args.posonlyargs + child.args.args + child.args.kwonlyargs]
                        symbol["vararg"] = child.args.vararg.arg if child.args.vararg else None
                        symbol["kwarg"] = child.args.kwarg.arg if child.args.kwarg else None
                    symbols.append(symbol)
                    visit(child, qualified)
                else:
                    visit(child, parent)
        visit(tree)
        selected = symbols[offset:offset + limit]
        more = offset + len(selected) < len(symbols)
        return {"ok": True, "path": path, "sha256": digest, "resolved_ref": resolved or None, "blob_sha": blob or None,
                "representation": "structure_only; no bodies, defaults or docstrings; not edit evidence",
                "symbols": selected, "total_symbols": len(symbols), "truncated": more,
                "next_cursor": {"offset": offset + len(selected), "expected_sha256": digest} if more else None}
    except (OSError, ValueError, UnicodeError, SyntaxError, RecursionError, subprocess.TimeoutExpired) as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500], "line": getattr(error, "lineno", None)}


@mcp.tool()
async def server_diagnostics() -> dict:
    """Read build/schema identity and bounded aggregate metrics; never return arguments, tokens or payloads."""
    tools = await mcp.list_tools()
    return await asyncio.to_thread(_diagnostics_payload, tools)


def _diagnostics_payload(tools: Any) -> dict:
    schemas = [tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in tools]
    fingerprint = hashlib.sha256(json.dumps(schemas, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    try:
        source_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    except OSError:
        source_sha = None
    with METRICS_LOCK:
        metrics = {name: dict(values) for name, values in TOOL_METRICS.items()}
        http_metrics = dict(HTTP_METRICS)
    with LOG_CACHE_LOCK:
        cache = {"entries": len(LOG_SNAPSHOT_CACHE), "text_bytes": sum(item["bytes"] for item in LOG_SNAPSHOT_CACHE.values()),
                 "maximum_bytes": LOG_CACHE_MAX_BYTES, "ttl_seconds": LOG_CACHE_TTL}
    return {"ok": True, "source_sha256": source_sha, "schema_sha256": fingerprint, "sdk_version": importlib.metadata.version("mcp"),
            "profile": TOOL_PROFILE, "read_only": READ_ONLY, "registered_tool_count": len(tools),
            "uptime_seconds": round(time.monotonic() - BOOT_MONOTONIC, 3), "tool_metrics": metrics, "github_http_metrics": http_metrics,
            "log_cache": cache, "metrics_scope": "in-process aggregate text bytes and durations, not tokens or model latency; no payload logging"}


# Single source of truth for catalog grouping. Core order is task order;
# github/other groups derive from the registered set at call time so the
# catalog cannot drift from reality.
TOOL_GROUPS: dict[str, list[str]] = {
    "core": ["moory_capabilities", "moory_tool_catalog", "server_diagnostics",
             "list_projects", "git_status", "list_branches", "recent_commits",
             "git_diff", "list_tracked_files", "read_tracked_file",
             "read_tracked_files", "search_tracked_code", "worker_context",
             "prepare_change_context", "repo_map", "find_symbol",
             "find_references", "code_outline", "review_diff", "affected_tests",
             "affected_tests_shadow",
             "validate_changes", "validate_project", "worker_benchmark",
             "release_readiness", "inspect_ci_failure", "sync_project",
             "checkout_branch", "create_branch", "discard_local_changes",
             "apply_change_set", "apply_unified_patch", "commit_changes",
             "push_project", "run_tests", "test_job_status",
             "cancel_test_job", "github_health", "github_get_actions_log",
             "github_get_workflow_run", "github_list_workflow_runs",
             "github_get_pull_request", "github_create_pull_request"],
    "git": ["delete_branch", "merge_branch", "rename_branch"],
}


@mcp.tool()
def moory_tool_catalog(profile: Literal["core", "git", "github", "all"] = "core") -> dict:
    """Discover compact task-oriented tool profiles without hiding the full escape hatch.

    profile=core matches the core registration profile exactly; profile=all
    lists every registered tool exactly once across core/git/github/other.
    """
    registered = set(getattr(mcp, "_moory_registered_names", set()))
    core = list(TOOL_GROUPS["core"])
    git = [name for name in TOOL_GROUPS["git"] if name in registered]
    github = sorted(name for name in registered
                    if name.startswith("github_") and name not in core)
    other = sorted(registered - set(core) - set(git) - set(github))
    groups = {"core": core, "git": git, "github": github, "other": other}
    selected = groups if profile == "all" else {profile: groups[profile]}
    return {
        "ok": True,
        "profile": profile,
        "tools": {group: [name for name in names if _tool_exposed(name)] for group, names in selected.items()},
        "omitted_by_policy": sum(not _tool_exposed(name) for names in selected.values() for name in names),
        "available_profiles": ["core", "git", "github", "all"],
        "dynamic_hiding": False,
        "registration_profile": TOOL_PROFILE, "server_read_only": READ_ONLY,
        "selection_policy": "Operator-controlled startup configuration filters registered tools; this catalog does not change session policy.",
        "next_recommended_action": "Start with the core profile; request git or github only when the task requires it.",
    }

@mcp.tool()
def worker_context(
    project: ProjectName,
    operation: Literal["overview", "search"] = "overview",
    query: str = "",
    detail: Literal["summary", "evidence", "full"] = "summary",
    limit: int = 20,
    regex: bool = False,
    ignore_case: bool = False,
    path_contains: str = "",
    cursor: str = "",
    maximum_chars: int = 0,
) -> dict:
    """Repository overview or code search with three context levels.

    operation=search finds fixed text, or an extended regular expression with
    regex=true; ignore_case and path_contains narrow results. detail controls
    context size: summary = match line only, evidence = 3 lines around each
    match, full = 12 lines around. Start with summary, use evidence before
    edits, and full only when evidence is insufficient. Search returns exact
    totals with cursor pagination (next_cursor) and a maximum_chars budget.
    """
    # Keep detail=full as an explicit escape hatch; never silently hide unavailable context.
    config = PROJECTS.get(project)
    if config is None:
        return _err("unknown_project", "Unknown project")
    if operation not in {"overview", "search"} or detail not in {"summary", "evidence", "full"}:
        return _err("invalid_argument", "Invalid worker operation or detail level")

    # Search needs neither HEAD nor the inventory; requiring them
    # made worker search fail on empty/huge repos that
    # search_tracked_code handles fine.
    files: list[str] = []
    cache_hit = False
    if operation == "overview":
        head_result = run_git(project, ["rev-parse", "HEAD"])
        if not head_result["ok"]:
            return head_result
        head_sha = head_result["output"].strip()
        inventory = run_git(project, ["ls-files", "-z"], output_limit=2_000_000)
        if not inventory.get("ok"):
            return inventory
        if inventory.get("truncated"):
            return _err("inventory_incomplete", "Tracked-file inventory is incomplete", retryable=True, stage="preflight", truncated=True)
        inventory_sha = hashlib.sha256(inventory["output"].encode("utf-8")).hexdigest()
        cache_key = (project, head_sha, inventory_sha)
        with CONTEXT_CACHE_LOCK:
            cached = CONTEXT_CACHE.get(cache_key)
        if cached is None:
            files = [path for path in inventory["output"].split("\x00") if path]
            with CONTEXT_CACHE_LOCK:
                if len(CONTEXT_CACHE) >= MAX_CONTEXT_CACHE_ENTRIES:
                    CONTEXT_CACHE.pop(next(iter(CONTEXT_CACHE)))
                CONTEXT_CACHE[cache_key] = {"files": list(files)}
        else:
            files = list(cached["files"])
            cache_hit = True

    if operation == "overview":
        status = run_git(project, ["status", "--short", "--branch"])
        head = run_git(project, ["log", "-1", "--pretty=format:%H|%s"])
        clean_status = run_git(project, ["status", "--porcelain"])
        extensions: dict[str, int] = {}
        for path in files:
            suffix = Path(path).suffix.lower() or "[none]"
            extensions[suffix] = extensions.get(suffix, 0) + 1
        result: dict[str, Any] = {
            "ok": status["ok"] and head["ok"] and clean_status.get("ok", False),
            "project": project,
            "repository": str(config["repo"]),
            "allowed_branch": str(config["branch"]),
            "clean": bool(clean_status.get("ok") and not clean_status.get("output", "").strip()),
            "status": status["output"].strip(),
            "head": head["output"].strip(),
            "file_count": len(files),
            "top_extensions": sorted(extensions.items(), key=lambda item: (-item[1], item[0]))[:10],
            "detail": detail,
            "cache": {"strategy": "commit_sha+tracked_inventory", "head_sha": head_sha, "inventory_sha256": inventory_sha, "hit": cache_hit},
            "available_detail_levels": list(DETAIL_LEVELS),
            "truncated": False,
            "next_recommended_action": "Request evidence before making a code change." if detail == "summary" else "Read exact target ranges before editing.",
        }
        if detail in {"evidence", "full"}:
            result["top_level"] = sorted({path.split("/", 1)[0] for path in files})[:100]
            result["recent_commits"] = run_git(project, ["log", "-5", "--pretty=format:%h|%s"])["output"].splitlines()
            result["repository_map"] = {
                "tests": [path for path in files if "test" in path.lower()][:30],
                "workflows": [path for path in files if path.startswith(".github/workflows/")][:30],
                "configuration": [path for path in files if Path(path).name.lower() in {"pyproject.toml", "package.json", "build.gradle", "settings.gradle", "dockerfile", "requirements.txt", "requirements.lock"}][:30],
            }
        if detail == "full":
            result["files"] = files[:500]
            result["files_truncated"] = len(files) > 500
            result["truncated"] = len(files) > 500
        return result

    if not query or len(query) > 200 or "\n" in query or "\r" in query:
        return _err("invalid_argument", "Search query must be 1 to 200 characters")
    if not _valid_path_contains(path_contains):
        return _err("invalid_argument", "path_contains must be at most 200 characters without newlines")
    requested = max(1, min(limit, 100))
    safe_limit = min(requested, 50 if detail == "summary" else 30 if detail == "evidence" else 100)
    budget = max(1, min(maximum_chars or {"summary": 20_000, "evidence": 40_000, "full": 60_000}[detail], 120_000))
    fingerprint = _repo_fingerprint(project, "")
    query_fp = _query_fingerprint({"tool": "worker_context", "project": project, "query": query,
                                   "detail": detail, "regex": regex, "ignore_case": ignore_case,
                                   "path_contains": path_contains})
    offset, error = _decode_cursor(cursor, "worker_context", project, fingerprint, query_fp)
    if error:
        return error
    window: list[tuple[str, int]] = []
    total_matches = 0
    filtered_sensitive_matches = 0

    def sink(raw: str, _chars: int, _truncated: bool) -> None:
        nonlocal total_matches, filtered_sensitive_matches
        parsed = _parse_grep_sink(raw)
        if parsed is None or safe_search_candidate(project, parsed[0]) is None:
            filtered_sensitive_matches += 1
            return
        if path_contains and path_contains not in parsed[0]:
            return
        if offset <= total_matches < offset + safe_limit:
            window.append(parsed)
        total_matches += 1

    grep = run_git(project, _search_grep_args(query, regex, ignore_case), output_limit=0, line_sink=sink)
    if regex and grep["exit_code"] not in (0, 1):
        return _err("invalid_regex", "Invalid regular expression")
    if grep["exit_code"] not in (0, 1):
        return grep
    if offset > total_matches:
        return _err("cursor_invalid", "Cursor offset is beyond the result set; restart without cursor", stage="pagination")
    matches: list[dict[str, Any]] = []
    context_radius = 0 if detail == "summary" else 3 if detail == "evidence" else 12
    source_cache: dict = {
        "__preverified__": _preverify_tracked(
            project, [path for path, _ in window], "")}
    unavailable = 0
    snippets_truncated = False
    returned_chars = 0
    consumed = 0
    for path, line_number in window:
        try:
            content, digest, redacted = _masked_search_source(project, path, "", source_cache)
            preview = content[line_number - 1]
        except (ValueError, OSError, UnicodeError, IndexError):
            unavailable += 1
            consumed += 1
            continue
        clipped = len(preview) > 500
        item: dict[str, Any] = {"path": path, "line": line_number, "preview": preview[:500],
                                "sha256": digest, "redacted": redacted, "preview_truncated": clipped}
        if context_radius:
            start_line = max(1, line_number - context_radius)
            end_line = min(len(content), line_number + context_radius)
            context = "\n".join(content[start_line - 1:end_line])
            clipped |= len(context) > 12000
            item.update({"context_start": start_line, "context_end": end_line, "context": context[:12000],
                         "context_truncated": len(context) > 12000})
        item_chars = len(json.dumps(item, ensure_ascii=False))
        if matches and returned_chars + item_chars > budget:
            break
        snippets_truncated |= clipped
        matches.append(item)
        returned_chars += item_chars
        consumed += 1
    next_offset = offset + consumed
    return {
        "ok": True,
        "operation": "search",
        "detail": detail,
        "query": query,
        "search_mode": "regex" if regex else "fixed",
        "ignore_case": ignore_case,
        "path_contains": path_contains,
        "matches": matches,
        "total_matches": total_matches,
        "filtered_sensitive_matches": filtered_sensitive_matches,
        "offset": offset,
        "maximum_chars": budget,
        "returned_chars": returned_chars,
        "budget_truncated": consumed < len(window),
        "truncated": next_offset < total_matches or snippets_truncated,
        "unavailable_matches": unavailable,
        "next_cursor": (_encode_cursor("worker_context", project, next_offset, fingerprint, query_fp)
                        if next_offset < total_matches else None),
        "available_detail_levels": list(DETAIL_LEVELS),
        "next_recommended_action": "Request evidence before editing." if detail == "summary" else "Read exact target ranges; use full only when this evidence is insufficient.",
    }

@mcp.tool()
def prepare_change_context(
    project: ProjectName,
    objective: str,
    search_terms: list[str],
    detail: Literal["summary", "evidence", "full"] = "summary",
    limit: int = 20,
    maximum_chars: int = 40_000,
) -> dict:
    """Search several bounded terms in one call and rank the files that deserve exact reads before editing."""
    clean_objective = objective.strip()
    if not clean_objective or len(clean_objective) > 500:
        return _err("invalid_argument", "Objective must be 1 to 500 characters")
    if detail not in DETAIL_LEVELS:
        return _err("invalid_argument", "Invalid detail level")
    terms = list(dict.fromkeys(term.strip() for term in search_terms if term.strip()))
    if not terms or len(terms) > 8 or any(len(term) > 200 for term in terms):
        return _err("invalid_argument", "Provide 1 to 8 search terms, each at most 200 characters")
    safe_limit = max(1, min(limit, 50))
    budget = max(1, min(maximum_chars, 120_000))
    per_term_budget = max(2_000, budget // len(terms))
    searches: list[dict[str, Any]] = []
    scores: dict[str, int] = {}
    unavailable: dict[str, str] = {}
    truncated = False
    for term in terms:
        result = worker_context(project, operation="search", query=term, detail=detail, limit=safe_limit, maximum_chars=per_term_budget)
        if not result.get("ok"):
            unavailable[term] = str(result.get("error", "Search unavailable"))[:300]
            continue
        searches.append({"term": term, "matches": result.get("matches", []), "total_matches": result.get("total_matches", 0)})
        truncated = truncated or bool(result.get("truncated"))
        for match in result.get("matches", []):
            path = str(match.get("path", ""))
            if path:
                scores[path] = scores.get(path, 0) + 1
    ranked = [{"path": path, "score": score} for path, score in sorted(scores.items(), key=lambda item: (-item[1], item[0]))[:safe_limit]]
    return {
        "ok": True,
        "partial": bool(unavailable),
        "objective": clean_objective,
        "detail": detail,
        "available_detail_levels": list(DETAIL_LEVELS),
        "searches": searches,
        "ranked_files": ranked,
        "truncated": truncated,
        "maximum_chars": budget,
        "unavailable": unavailable,
        "next_recommended_action": "Read exact ranges in the top-ranked files before generating a patch.",
    }


@mcp.tool()
def worker_benchmark(project: ProjectName, query: str = "") -> dict:
    """Compare actual granular and Worker tool payloads with deterministic byte and call measurements."""
    if len(query) > 200:
        return {"ok": False, "error": "Benchmark query must be at most 200 characters"}
    baseline_started = time.perf_counter()
    baseline = {
        "status": git_status(project),
        "commits": recent_commits(project, limit=5),
        "files": list_tracked_files(project, limit=500),
    }
    if query:
        baseline["search"] = search_tracked_code(project, query, maximum_results=50)
    baseline_elapsed_ms = round((time.perf_counter() - baseline_started) * 1000, 2)
    worker_started = time.perf_counter()
    worker = {
        "overview": worker_context(project, operation="overview", detail="summary", limit=20),
    }
    if query:
        worker["search"] = worker_context(project, operation="search", query=query, detail="summary", limit=10)
    worker_elapsed_ms = round((time.perf_counter() - worker_started) * 1000, 2)
    baseline_bytes = len(json.dumps(baseline, ensure_ascii=False).encode("utf-8"))
    worker_bytes = len(json.dumps(worker, ensure_ascii=False).encode("utf-8"))
    reduction = 0.0 if baseline_bytes == 0 else round((1 - worker_bytes / baseline_bytes) * 100, 2)
    baseline_calls = 4 if query else 3
    worker_calls = 2 if query else 1
    return {
        "ok": True,
        "measurement": "Actual serialized tool payloads measured as exact UTF-8 JSON bytes.",
        "token_claim": "Exact model tokens require the active model tokenizer; byte reduction is deterministic and tokenizer-independent input reduction.",
        "baseline": {"tool_calls": baseline_calls, "bytes": baseline_bytes, "elapsed_ms": baseline_elapsed_ms},
        "worker": {"tool_calls": worker_calls, "bytes": worker_bytes, "elapsed_ms": worker_elapsed_ms},
        "output_reduction_percent": reduction,
        "tool_call_reduction_percent": round((1 - worker_calls / baseline_calls) * 100, 2),
    }



# ---------------------------------------------------------------------------
# Phase 1b: symbol index (find_symbol / find_references / repo_map).
# Pure helpers take file texts / parsed records; only _get_symbol_index and
# the three tools touch git or the filesystem. Repository code is parsed
# with ast / regex only, never imported or executed.
# ---------------------------------------------------------------------------
SYMBOL_LANGUAGES = {".py": "python", ".kt": "kotlin", ".kts": "kotlin", ".java": "java"}
SYMBOL_MAX_FILE_BYTES = 1_000_000
SYMBOL_MAX_TOTAL_BYTES = 32_000_000
SYMBOL_MAX_FILES = 4_000
SYMBOL_MAX_REFS_PER_FILE = 20_000
SYMBOL_FILE_CACHE_MAX_ENTRIES = 4_096
SYMBOL_FILE_CACHE_MAX_RECORDS = 250_000
SYMBOL_INDEX_CACHE_MAX = 8
_SYMBOL_GENERATED_PARTS = {"build", "generated", "node_modules", ".gradle", "__pycache__", "vendor"}
SYMBOL_CACHE_LOCK = threading.RLock()
# (content_key, language) -> path-independent parse record. content_key is a
# git blob OID (dirty files: the OID their current bytes will commit as).
_SYMBOL_FILE_CACHE: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
_SYMBOL_FILE_CACHE_RECORDS = 0
# (project, resolved_ref, inventory_fingerprint) -> assembled index.
_SYMBOL_INDEX_CACHE: OrderedDict[tuple[str, str, str], dict[str, Any]] = OrderedDict()
_SYMBOL_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SYMBOL_DOTTED_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_BUILTIN_NAMES = frozenset({"print", "len", "str", "int", "float", "bool", "list", "dict", "set",
    "tuple", "type", "object", "super", "open", "range", "enumerate", "zip", "map", "filter",
    "sorted", "min", "max", "sum", "abs", "isinstance", "getattr", "setattr", "hasattr",
    "ValueError", "TypeError", "KeyError", "RuntimeError", "Exception", "id", "repr", "input"})


def _symbol_module(path: str) -> str | None:
    """Dotted module for a .py path; a leading src/ layout dir is dropped."""
    parts = path.split("/")
    if parts and parts[0] == "src":
        parts = parts[1:]
    if not parts:
        return None
    stem = parts[-1].rsplit(".", 1)[0]
    parts = parts[:-1] if stem == "__init__" else [*parts[:-1], stem]
    return ".".join(parts) if parts and all(_SYMBOL_NAME_RE.match(p) for p in parts) else None


def _is_generated_path(path: str) -> bool:
    return any(part in _SYMBOL_GENERATED_PARTS for part in path.split("/"))


class _PySymbols(ast.NodeVisitor):
    """One file -> {defs, imports, refs, scopes}; no path/module baked in."""

    def __init__(self) -> None:
        self.defs: list[dict[str, Any]] = []
        self.imports: list[dict[str, Any]] = []
        self.refs: list[dict[str, Any]] = []
        self.scopes: dict[str, dict[str, Any]] = {"": {"kind": "module", "parent": None, "bindings": {}}}
        self.stack: list[str] = [""]
        self.role = ""
        self.truncated = False
        self._skip_name_ids: set[int] = set()      # definition/local targets
        self._string_roles: dict[int, tuple[str, Any]] = {}  # id(Constant) -> (role, receiver)
        self.literals: list[dict[str, Any]] = []  # path-like string literals

    # -- helpers ---------------------------------------------------------
    @property
    def scope(self) -> str:
        return self.stack[-1]

    @property
    def scope_kind(self) -> str:
        return self.scopes[self.scope]["kind"]

    def _bind(self, name: str, binding: dict[str, Any]) -> None:
        self.scopes[self.scope]["bindings"][name] = binding

    def _ref(self, name: str, kind: str, node: ast.AST, chain: list[str] | None = None,
             role: str = "", receiver: Any = None) -> None:
        if len(self.refs) >= SYMBOL_MAX_REFS_PER_FILE:
            self.truncated = True
            return
        ref = {"name": name, "kind": kind, "role": role or self.role, "chain": chain,
               "line": getattr(node, "lineno", 0), "column": getattr(node, "col_offset", 0),
               "enclosing": self.scope}
        if receiver is not None:
            ref["receiver"] = receiver
        self.refs.append(ref)

    @staticmethod
    def _chain(node: ast.AST) -> list[str] | None:
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(node.id)
            return parts[::-1]
        return None

    def _qual(self, name: str) -> str:
        # Pseudo scopes (<lambda:N>/<comp:N>) do not appear in qualnames.
        base = ".".join(p for p in self.scope.split(".") if not p.startswith("<"))
        return f"{base}.{name}" if base else name

    def _push(self, qual: str, kind: str) -> None:
        self.scopes.setdefault(qual, {"kind": kind, "parent": self.scope, "bindings": {}})
        self.stack.append(qual)

    def _params(self, args: ast.arguments) -> None:
        all_args = args.posonlyargs + args.args + args.kwonlyargs
        for arg in all_args:
            binding: dict[str, Any] = {"type": "param"}
            chain = self._chain(arg.annotation) if arg.annotation else None
            if chain:
                binding["annotation_chain"] = chain
            self._bind(arg.arg, binding)
        for extra in (args.vararg, args.kwarg):
            if extra:
                self._bind(extra.arg, {"type": "param"})

    def _bind_targets(self, target: ast.AST, binding: dict[str, Any]) -> None:
        if isinstance(target, ast.Name):
            self._skip_name_ids.add(id(target))
            self._bind(target.id, binding)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._bind_targets(elt, binding)
        elif isinstance(target, ast.Starred):
            self._bind_targets(target.value, binding)
        else:  # Attribute / Subscript target: a real reference
            self.visit(target)

    # -- definitions -----------------------------------------------------
    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        qual = self._qual(node.name)
        kind = ("async_method" if isinstance(node, ast.AsyncFunctionDef) else "method") \
            if self.scope_kind == "class" else \
            ("async_function" if isinstance(node, ast.AsyncFunctionDef) else "function")
        self.defs.append({
            "name": node.name, "qualified_name": qual, "kind": kind,
            "start_line": min([node.lineno] + [d.lineno for d in node.decorator_list]),
            "end_line": node.end_lineno,
            "parameters": [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs],
            "decorators": [ast.unparse(d)[:120] for d in node.decorator_list],
        })
        self._bind(node.name, {"type": "definition", "qualified_name": qual})
        outer, self.role = self.role, "decorator"
        for decorator in node.decorator_list:
            self.visit(decorator)
        self.role = "annotation"
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            if arg.annotation:
                self.visit(arg.annotation)
        if node.returns:
            self.visit(node.returns)
        self.role = outer
        for default in [*node.args.defaults, *[d for d in node.args.kw_defaults if d]]:
            self.visit(default)
        self._push(qual, "function")
        self._params(node.args)
        for stmt in node.body:
            self.visit(stmt)
        self.stack.pop()

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        qual = self._qual(node.name)
        self.defs.append({
            "name": node.name, "qualified_name": qual, "kind": "class",
            "start_line": min([node.lineno] + [d.lineno for d in node.decorator_list]),
            "end_line": node.end_lineno,
            "bases": [ast.unparse(b)[:120] for b in node.bases],
            "decorators": [ast.unparse(d)[:120] for d in node.decorator_list],
        })
        self._bind(node.name, {"type": "definition", "qualified_name": qual})
        outer, self.role = self.role, "decorator"
        for decorator in node.decorator_list:
            self.visit(decorator)
        self.role = "base"
        for base in node.bases:
            self.visit(base)
        for keyword in node.keywords:
            self.visit(keyword.value)
        self.role = outer
        self._push(qual, "class")
        for stmt in node.body:
            self.visit(stmt)
        self.stack.pop()

    def _assign(self, targets: list[ast.AST], value: ast.AST | None, node: ast.AST) -> None:
        # x = SomeClass(...) / x = mod.SomeClass(...): remember the class so
        # x.method() can resolve exactly instead of name-only.
        instance = None
        if isinstance(value, ast.Call):
            chain = self._chain(value.func)
            if chain:
                instance = {"type": "instance", "class_chain": chain, "scope": self.scope}
        if value is not None and any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
            for sub in ast.walk(value):
                if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                    self._string_roles[id(sub)] = ("__all__", None)
        for target in targets:
            if self.scope_kind in {"module", "class"} and isinstance(target, (ast.Name, ast.Tuple, ast.List)):
                for name_node in [n for n in ast.walk(target) if isinstance(n, ast.Name)]:
                    if name_node.id == "__all__":
                        self._skip_name_ids.add(id(name_node))
                        continue
                    qual = self._qual(name_node.id)
                    self.defs.append({
                        "name": name_node.id, "qualified_name": qual,
                        "kind": "constant" if name_node.id.isupper() else "variable",
                        "start_line": name_node.lineno, "end_line": getattr(node, "end_lineno", name_node.lineno),
                    })
                    self._skip_name_ids.add(id(name_node))
                    self._bind(name_node.id, instance or {"type": "definition", "qualified_name": qual})
            else:
                self._bind_targets(target, instance or {"type": "local"})
        if value is not None:
            self.visit(value)

    def visit_Assign(self, node: ast.Assign) -> None:
        self._assign(node.targets, node.value, node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.annotation:
            outer, self.role = self.role, "annotation"
            self.visit(node.annotation)
            self.role = outer
        self._assign([node.target], node.value, node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name):
            self._ref(node.target.id, "name", node.target, role="augassign")
            if node.target.id == "__all__":
                for sub in ast.walk(node.value):
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                        self._string_roles[id(sub)] = ("__all__", None)
        else:
            self.visit(node.target)
        self.visit(node.value)

    # -- imports ---------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:  # import a.b as c -> c means module a.b
                local, base = alias.asname, alias.name
            else:             # import a.b -> a means module a
                local, base = alias.name.split(".")[0], alias.name.split(".")[0]
            self.imports.append({"local": local, "imported": "", "module": alias.name,
                                 "level": 0, "line": node.lineno, "enclosing": self.scope})
            self._bind(local, {"type": "import", "base": base, "level": 0, "imported": ""})

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name == "*":
                self.imports.append({"local": "*", "imported": "*", "module": node.module or "",
                                     "level": node.level, "line": node.lineno, "enclosing": self.scope})
                self._bind("*", {"type": "star", "base": node.module or "", "level": node.level})
                continue
            local = alias.asname or alias.name
            base = f"{node.module}.{alias.name}" if node.module else alias.name
            self.imports.append({"local": local, "imported": alias.name, "module": node.module or "",
                                 "level": node.level, "line": node.lineno, "enclosing": self.scope})
            self._bind(local, {"type": "import", "base": base, "level": node.level,
                               "imported": alias.name, "from_module": node.module or ""})

    # -- scopes that bind locals -----------------------------------------
    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in [*node.args.defaults, *[d for d in node.args.kw_defaults if d]]:
            self.visit(default)
        self._push(f"{self.scope}.<lambda:{node.lineno}>" if self.scope else f"<lambda:{node.lineno}>", "function")
        self._params(node.args)
        self.visit(node.body)
        self.stack.pop()

    def _comprehension(self, node: ast.AST, parts: list[ast.AST]) -> None:
        self._push(f"{self.scope}.<comp:{node.lineno}>" if self.scope else f"<comp:{node.lineno}>", "function")
        for part in parts:
            self.visit(part)
        self.stack.pop()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._comprehension(node, [*node.generators, node.elt])
    visit_SetComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._comprehension(node, [*node.generators, node.key, node.value])

    def visit_comprehension(self, node: ast.comprehension) -> None:
        self.visit(node.iter)
        self._bind_targets(node.target, {"type": "local"})
        for condition in node.ifs:
            self.visit(condition)

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        self._bind_targets(node.target, {"type": "local"})
        for stmt in [*node.body, *node.orelse]:
            self.visit(stmt)
    visit_AsyncFor = visit_For

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars:
                self._bind_targets(item.optional_vars, {"type": "local"})
        for stmt in node.body:
            self.visit(stmt)
    visit_AsyncWith = visit_With

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type:
            self.visit(node.type)
        if node.name:
            self._bind(node.name, {"type": "local"})
        for stmt in node.body:
            self.visit(stmt)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        self._bind_targets(node.target, {"type": "local"})

    def visit_Global(self, node: ast.Global) -> None:
        for name in node.names:
            self._bind(name, {"type": "global"})
            self._ref(name, "name", node, role="global")
    visit_Nonlocal = visit_Global

    def visit_MatchAs(self, node: ast.MatchAs) -> None:
        if node.pattern:
            self.visit(node.pattern)
        if node.name:
            self._bind(node.name, {"type": "local"})

    def visit_MatchStar(self, node: ast.MatchStar) -> None:
        if node.name:
            self._bind(node.name, {"type": "local"})

    # -- references --------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Name):
            self._ref(func.id, "call", func)
            if func.id in {"getattr", "setattr", "hasattr", "delattr"} and len(node.args) >= 2 \
                    and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                receiver = self._chain(node.args[0]) or (
                    [node.args[0].id] if isinstance(node.args[0], ast.Name) else None)
                self._string_roles[id(node.args[1])] = (func.id, receiver)
        elif isinstance(func, ast.Attribute) and self._chain(func):
            chain = self._chain(func)
            self._ref(chain[-1], "call", func, chain=chain)
        else:
            self.visit(func)
        for arg in node.args:
            self.visit(arg)
        for keyword in node.keywords:
            self.visit(keyword.value)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        chain = self._chain(node)
        role = self.role or ("store" if isinstance(node.ctx, ast.Store)
                              else "delete" if isinstance(node.ctx, ast.Del) else "")
        if chain:
            self._ref(chain[-1], "attribute", node, chain=chain, role=role)
        else:
            self.visit(node.value)
            self._ref(node.attr, "attribute", node, role=role,
                      receiver={"kind": type(node.value).__name__})

    def visit_Name(self, node: ast.Name) -> None:
        if id(node) in self._skip_name_ids:
            return
        if isinstance(node.ctx, ast.Load):
            self._ref(node.id, "name", node)
        elif isinstance(node.ctx, ast.Del):
            self._ref(node.id, "name", node, role="delete")
        else:
            self._ref(node.id, "name", node, role="store")

    def visit_Constant(self, node: ast.Constant) -> None:
        if not isinstance(node.value, str) or len(node.value) > 300:
            return
        # Path-like literals (loaded modules, data files, scripts) feed the
        # affected_tests graph; bounded and never returned raw.
        if ("/" in node.value or "\\" in node.value or Path(node.value).suffix.lower()
                in {".py", ".json", ".yaml", ".yml", ".toml", ".sql", ".sh",
                    ".md", ".txt", ".html", ".css", ".js"}) \
                and len(self.literals) < 2_000:
            self.literals.append({"value": node.value, "line": node.lineno})
        if len(node.value) > 200:
            return
        role, receiver = self._string_roles.get(id(node), ("string", None))
        if _SYMBOL_DOTTED_RE.match(node.value):
            parts = node.value.split(".")
            self._ref(parts[-1], "string", node, chain=parts, role=role, receiver=receiver)


def _parse_python_symbols(text: str) -> dict[str, Any]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError) as error:
        return {"defs": [], "imports": [], "refs": [], "scopes": {}, "literals": [],
                "error": {"line": getattr(error, "lineno", None), "error": str(error)[:300]},
                "truncated": False}
    # Docstrings are prose, not string references.
    visitor = _PySymbols()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) \
                and node.body and isinstance(node.body[0], ast.Expr) \
                and isinstance(node.body[0].value, ast.Constant) \
                and isinstance(node.body[0].value.value, str):
            visitor._string_roles[id(node.body[0].value)] = ("docstring", None)
    original = visitor.visit_Constant
    def visit_constant(node: ast.Constant) -> None:
        if visitor._string_roles.get(id(node), ("", None))[0] != "docstring":
            original(node)
    visitor.visit_Constant = visit_constant  # type: ignore[method-assign]
    visitor.visit(tree)
    return {"defs": visitor.defs, "imports": visitor.imports, "refs": visitor.refs,
            "scopes": visitor.scopes, "literals": visitor.literals,
            "error": None, "truncated": visitor.truncated}


_JVM_TYPE_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|open|final|abstract|sealed|data|value|"
    r"static|inner|annotation|enum|expect|actual)\s+)*"
    r"(class|interface|object|enum\s+class|data\s+class|sealed\s+class|annotation\s+class|"
    r"record|@interface|typealias)\s+([A-Za-z_][A-Za-z0-9_]*)")
_JVM_KOTLIN_FUN_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|open|final|abstract|override|suspend|"
    r"inline|tailrec|operator|infix|external|expect|actual|static)\s+)*"
    r"fun\s+(?:<[^>]+>\s*)?(?:[A-Za-z_][\w.<>?]*\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_JVM_KOTLIN_VAL_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|open|final|abstract|override|lateinit|"
    r"const|static)\s+)*(val|var)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_JVM_JAVA_METHOD_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|native|"
    r"default|strictfp)\s+)+(?:<[^>]+>\s*)?"
    r"(?:[A-Za-z_][\w.<>?,\[\] ]*?\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*"
    r"(?:throws\s+[\w.,\s]+)?[{;]\s*$")
_JVM_JAVA_FIELD_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|volatile|transient)\s+)+"
    r"[A-Za-z_][\w.<>?,\[\]]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=[^;]*)?;\s*$")
_JVM_PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z_][\w.]*)")
_JVM_NOT_METHODS = {"if", "for", "while", "switch", "catch", "return", "new", "synchronized"}


def _parse_jvm_symbols(text: str, language: str) -> dict[str, Any]:
    """Regex/brace-depth outline for Kotlin/Java. Approximate by design:
    multiline signatures, generics-heavy declarations and macros are missed;
    every symbol carries approximate=True and no references are derived."""
    defs: list[dict[str, Any]] = []
    package = None
    stack: list[tuple[str, int]] = []  # (type name, brace depth at declaration)
    depth = 0
    in_block_comment = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw
        if in_block_comment:
            if "*/" not in line:
                continue
            line = line.split("*/", 1)[1]
            in_block_comment = False
        line = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
        line = line.split("//", 1)[0]
        if "/*" in line:
            head, _, tail = line.partition("/*")
            if "*/" in tail:
                line = head + tail.split("*/", 1)[1]
            else:
                line, in_block_comment = head, True
        if package is None and (match := _JVM_PACKAGE_RE.match(line)):
            package = match.group(1)
        while stack and depth < stack[-1][1]:
            stack.pop()
        parent = ".".join(name for name, _ in stack)
        match = _JVM_TYPE_RE.match(line)
        if match:
            kind_word, name = match.group(1), match.group(2)
            kind = "interface" if "interface" in kind_word else \
                "object" if kind_word == "object" else \
                "typealias" if kind_word == "typealias" else "class"
            defs.append({"name": name, "qualified_name": f"{parent}.{name}" if parent else name,
                         "kind": kind, "start_line": number, "end_line": None, "approximate": True})
            if "{" in line:
                stack.append((name, depth + line.count("{") - line.count("}")))
        else:
            fun = _JVM_KOTLIN_FUN_RE.match(line) if language == "kotlin" else None
            val = _JVM_KOTLIN_VAL_RE.match(line) if language == "kotlin" and not fun else None
            method = _JVM_JAVA_METHOD_RE.match(line) if language == "java" else None
            field = _JVM_JAVA_FIELD_RE.match(line) if language == "java" and not method else None
            found = None
            if fun:
                found = (fun.group(1), "method" if parent else "function")
            elif val:
                found = (val.group(2), "constant" if val.group(2).isupper() else "variable")
            elif method and method.group(1) not in _JVM_NOT_METHODS:
                found = (method.group(1), "method" if parent else "function")
            elif field:
                found = (field.group(1), "constant" if field.group(1).isupper() else "variable")
            if found:
                name, kind = found
                defs.append({"name": name, "qualified_name": f"{parent}.{name}" if parent else name,
                             "kind": kind, "start_line": number, "end_line": None, "approximate": True})
        depth += line.count("{") - line.count("}")
        if depth < 0:
            depth = 0
    return {"defs": defs, "imports": [], "refs": [], "scopes": {}, "literals": [],
            "error": None, "truncated": False, "package": package}


def _parse_symbol_file(language: str, text: str) -> dict[str, Any]:
    return _parse_python_symbols(text) if language == "python" else _parse_jvm_symbols(text, language)


def _assemble_symbol_index(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """entries: [{path, language, content_key, record}] -> queryable index.
    Cached records are never mutated; defs are copied and enriched here."""
    files: dict[str, Any] = {}
    defs: list[dict[str, Any]] = []
    by_name: dict[str, list[dict[str, Any]]] = {}
    by_module_qual: dict[str, list[dict[str, Any]]] = {}
    by_id: dict[str, dict[str, Any]] = {}
    modules: set[str] = set()
    parse_errors: list[dict[str, Any]] = []
    ref_name_counts: dict[str, int] = {}
    effective_refs: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
    imports_by_name: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
    for entry in entries:
        path, language, record = entry["path"], entry["language"], entry["record"]
        module = _symbol_module(path) if language == "python" else record.get("package")
        if module:
            modules.add(module)
        file_defs = []
        for raw in record["defs"]:
            symbol = {**raw, "id": f"{path}::{raw['qualified_name']}", "path": path,
                      "language": language, "module": module,
                      "module_qualified_name": f"{module}.{raw['qualified_name']}" if module else None,
                      "approximate": bool(raw.get("approximate", language != "python")),
                      "generated": _is_generated_path(path)}
            file_defs.append(symbol)
            defs.append(symbol)
            by_name.setdefault(symbol["name"], []).append(symbol)
            if symbol["module_qualified_name"]:
                by_module_qual.setdefault(symbol["module_qualified_name"], []).append(symbol)
            by_id.setdefault(symbol["id"], symbol)
        if record.get("error"):
            parse_errors.append({"path": path, **record["error"]})
        file = {"path": path, "language": language, "module": module,
                "is_init": Path(path).name == "__init__.py",
                "content_key": entry["content_key"], "record": record,
                "defs": file_defs, "generated": _is_generated_path(path),
                "truncated": bool(record.get("truncated"))}
        files[path] = file
        for imp in record["imports"]:
            imports_by_name.setdefault(imp["imported"], []).append((file, imp))
        for ref in record["refs"]:
            ref_name_counts[ref["name"]] = ref_name_counts.get(ref["name"], 0) + 1
            effective = ref["name"]
            if language == "python" and not ref.get("chain"):
                # from a import helper as h; h() must be found under "helper".
                binding, _ = _lookup_binding(file, ref["enclosing"], ref["name"])
                if binding and binding["type"] == "import" and binding.get("imported"):
                    effective = binding["imported"]
            effective_refs.setdefault(effective, []).append((file, ref))
    return {"files": files, "defs": defs, "by_name": by_name,
            "by_module_qual": by_module_qual, "by_id": by_id, "modules": modules,
            "parse_errors": parse_errors, "ref_name_counts": ref_name_counts,
            "effective_refs": effective_refs, "imports_by_name": imports_by_name}


def _index_from_texts(texts: dict[str, str], cache: OrderedDict | None = None) -> tuple[dict[str, Any], dict[str, int]]:
    """Pure entry point (tests, prototypes): {path: text} -> (index, stats).
    Pass the same cache dict across calls to observe hit/invalidation."""
    entries, hits, misses = [], 0, 0
    for path in sorted(texts):
        language = SYMBOL_LANGUAGES.get(Path(path).suffix.lower())
        if language is None or is_sensitive_path(path):
            continue
        key = ("wt:" + hashlib.sha256(texts[path].encode("utf-8")).hexdigest(), language)
        if cache is not None and key in cache:
            record, hits = cache[key], hits + 1
            cache.move_to_end(key)
        else:
            record, misses = _parse_symbol_file(language, texts[path]), misses + 1
            if cache is not None:
                cache[key] = record
        entries.append({"path": path, "language": language, "content_key": key[0], "record": record})
    return _assemble_symbol_index(entries), {"cache_hits": hits, "cache_misses": misses}


def _resolve_import_base(file: dict[str, Any], base: str, level: int) -> str | None:
    """Absolute dotted name an import binding stands for, or None if the
    relative import escapes the known package."""
    if not level:
        return base or None
    module = file.get("module")
    if not module:
        return None
    package = module if file.get("is_init") else module.rpartition(".")[0]
    parts = package.split(".") if package else []
    if level - 1 > len(parts):
        return None
    parts = parts[:len(parts) - (level - 1)] if level > 1 else parts
    if base:
        parts = [*parts, *base.split(".")]
    return ".".join(parts) or None


def _lookup_binding(file: dict[str, Any], enclosing: str, name: str) -> tuple[dict[str, Any] | None, bool]:
    """(binding, star_import_seen) walking scopes outward. Class scopes are
    visible only to code directly in the class body, matching Python."""
    scopes = file["record"]["scopes"]
    star = False
    scope, first = enclosing, True
    while scope is not None and scope in scopes:
        info = scopes[scope]
        if first or info["kind"] != "class":
            if name in info["bindings"]:
                return info["bindings"][name], star
            if "*" in info["bindings"]:
                star = True
        first = False
        scope = info["parent"]
    return None, star


def _enclosing_class(file: dict[str, Any], enclosing: str) -> str | None:
    scopes = file["record"]["scopes"]
    scope = enclosing
    while scope is not None and scope in scopes:
        if scopes[scope]["kind"] == "class":
            return scope
        scope = scopes[scope]["parent"]
    return None


def _exact(index: dict[str, Any], module_qual: str) -> dict[str, Any] | None:
    found = index["by_module_qual"].get(module_qual) or []
    return found[0] if found else None


def _resolve_class_chain(index: dict[str, Any], file: dict[str, Any],
                         chain: list[str], scope: str) -> str | None:
    """Module-qualified class name for Service / mod.Service, or None."""
    binding, _ = _lookup_binding(file, scope, chain[0])
    if binding and binding["type"] == "import":
        base = _resolve_import_base(file, binding["base"], binding["level"])
        return ".".join([base, *chain[1:]]) if base else None
    if binding and binding["type"] == "definition" and file.get("module"):
        return ".".join([file["module"], binding["qualified_name"], *chain[1:]])
    if len(chain) == 1:
        for symbol in file["defs"]:
            if symbol["name"] == chain[0] and symbol["kind"] == "class" and file.get("module"):
                return f"{file['module']}.{symbol['qualified_name']}"
    return None


def _resolve_ref(index: dict[str, Any], file: dict[str, Any], ref: dict[str, Any]) -> dict[str, Any]:
    """Classify one reference: {confidence, target_id, reason} where
    confidence is exact | name-only | ambiguous | excluded. Excluded means
    provably bound elsewhere (local shadow, external import, other def);
    exact target_id may still point at a def the caller did not ask for."""
    name, chain = ref["name"], ref.get("chain")
    candidates = index["by_name"].get(name, [])

    def by_count(reason: str) -> dict[str, Any]:
        if not candidates:
            return {"confidence": "excluded", "target_id": None, "reason": "no_definition"}
        return {"confidence": "name-only" if len(candidates) == 1 else "ambiguous",
                "target_id": candidates[0]["id"] if len(candidates) == 1 else None, "reason": reason}

    def from_base(base: str | None, middle: list[str], external_reason: str) -> dict[str, Any]:
        if base is None:
            return {"confidence": "ambiguous", "target_id": None, "reason": "unresolved_relative_import"}
        qual = ".".join([base, *middle, name])
        target = _exact(index, qual)
        if target:
            return {"confidence": "exact", "target_id": target["id"], "reason": "qualified_import"}
        root_module = base.split(".")[0]
        if base in index["modules"] or any(m == base or m.startswith(base + ".") for m in index["modules"]) \
                or root_module in {m.split(".")[0] for m in index["modules"]} and base.rpartition(".")[0] in index["modules"]:
            return {"confidence": "ambiguous", "target_id": None, "reason": "repo_module_attribute_unresolved"}
        return {"confidence": "excluded", "target_id": None, "reason": external_reason}

    if ref["kind"] == "string":
        if ref.get("role") == "__all__" and not ref["enclosing"]:
            for symbol in file["defs"]:
                if symbol["name"] == name and "." not in symbol["qualified_name"]:
                    return {"confidence": "exact", "target_id": symbol["id"], "reason": "dunder_all"}
            return {"confidence": "ambiguous", "target_id": None, "reason": "dunder_all_unresolved"}
        receiver = ref.get("receiver")
        if ref.get("role") in {"getattr", "setattr", "hasattr", "delattr"} and receiver:
            binding, _ = _lookup_binding(file, ref["enclosing"], receiver[0])
            if binding and binding["type"] == "import":
                return from_base(_resolve_import_base(file, binding["base"], binding["level"]),
                                 receiver[1:], "external_getattr")
            if binding and binding["type"] == "definition":
                qual = ".".join([binding["qualified_name"], *receiver[1:], name])
                for symbol in file["defs"]:
                    if symbol["qualified_name"] == qual:
                        return {"confidence": "exact", "target_id": symbol["id"], "reason": "getattr_on_definition"}
        result = by_count("string_literal")
        if result["confidence"] == "name-only":
            result["confidence"] = "ambiguous"  # a bare string never proves identity
            result["target_id"] = None
        return result

    if chain and len(chain) > 1:  # attribute / method call a.b.name
        root, middle = chain[0], chain[1:-1]
        if root in {"self", "cls"}:
            class_qual = _enclosing_class(file, ref["enclosing"])
            if class_qual:
                qual = ".".join([class_qual, *middle, name])
                for symbol in file["defs"]:
                    if symbol["qualified_name"] == qual:
                        return {"confidence": "exact", "target_id": symbol["id"], "reason": "self_attribute"}
            return by_count("self_attribute_inherited_or_dynamic")
        binding, _ = _lookup_binding(file, ref["enclosing"], root)
        if binding is None:
            target = _exact(index, ".".join(chain))
            if target:
                return {"confidence": "name-only", "target_id": target["id"],
                        "reason": "unbound_qualified_name_matches_module"}
            return by_count("unbound_receiver")
        if binding["type"] == "import":
            return from_base(_resolve_import_base(file, binding["base"], binding["level"]),
                             middle, "external_import")
        if binding["type"] == "definition":
            qual = ".".join([binding["qualified_name"], *middle, name])
            for symbol in file["defs"]:
                if symbol["qualified_name"] == qual:
                    return {"confidence": "exact", "target_id": symbol["id"], "reason": "definition_attribute"}
            return {"confidence": "ambiguous", "target_id": None, "reason": "definition_attribute_unresolved"}
        class_chain = binding.get("class_chain") or binding.get("annotation_chain")
        if class_chain and not middle:
            resolved = _resolve_class_chain(index, file, class_chain,
                                            binding.get("scope", ref["enclosing"]))
            if resolved:
                target = _exact(index, f"{resolved}.{name}")
                if target:
                    return {"confidence": "exact", "target_id": target["id"],
                            "reason": "instance_attribute"}
                return {"confidence": "ambiguous", "target_id": None,
                        "reason": "instance_attribute_unresolved"}
        return by_count("unknown_receiver_type")  # local/param object: obj.name()

    # Bare name / call.
    binding, star = _lookup_binding(file, ref["enclosing"], name)
    if binding is not None and binding["type"] == "global":
        binding = file["record"]["scopes"].get("", {}).get("bindings", {}).get(name)
        if binding is not None and binding["type"] == "global":
            binding = None
    if binding is not None:
        if binding["type"] in {"local", "param", "instance"}:
            return {"confidence": "excluded", "target_id": None, "reason": "local_shadow"}
        if binding["type"] == "definition":
            for symbol in file["defs"]:
                if symbol["qualified_name"] == binding["qualified_name"]:
                    return {"confidence": "exact", "target_id": symbol["id"], "reason": "same_scope_definition"}
            return {"confidence": "ambiguous", "target_id": None, "reason": "definition_not_indexed"}
        if binding["type"] == "import":
            if not binding.get("imported"):  # bare use of an imported module name
                return {"confidence": "excluded", "target_id": None, "reason": "module_name"}
            base = _resolve_import_base(file, binding["base"], binding["level"])
            target = _exact(index, base) if base else None
            if target:
                return {"confidence": "exact", "target_id": target["id"], "reason": "import_alias"}
            return from_base(base.rpartition(".")[0] if base else None, [], "external_import") \
                if base else {"confidence": "ambiguous", "target_id": None, "reason": "unresolved_relative_import"}
    for symbol in file["defs"]:  # module-level def in the same file
        if symbol["name"] == name and "." not in symbol["qualified_name"]:
            return {"confidence": "exact", "target_id": symbol["id"], "reason": "same_module_definition"}
    if star:
        return {"confidence": "ambiguous", "target_id": None, "reason": "star_import"}
    if name in _BUILTIN_NAMES and candidates:
        return {"confidence": "ambiguous", "target_id": None, "reason": "builtin_name"}
    return by_count("unbound_name")


def _select_targets(index: dict[str, Any], symbol: str) -> list[dict[str, Any]]:
    """symbol grammar: 'name' | 'dotted.qualname' (suffix match) | 'path::qualname'."""
    if "::" in symbol:
        path, _, qual = symbol.partition("::")
        return [d for d in index["defs"] if d["path"] == path and d["qualified_name"] == qual]
    if "." in symbol:
        return [d for d in index["defs"]
                if d["qualified_name"] == symbol or d["qualified_name"].endswith("." + symbol)
                or (d["module_qualified_name"] or "").endswith("." + symbol)]
    return list(index["by_name"].get(symbol, []))


def _find_symbol_in_index(index: dict[str, Any], name: str, kind: str = "any",
                          match: str = "exact", language: str = "any",
                          limit: int = 50, offset: int = 0) -> dict[str, Any]:
    if "::" in name or "." in name:
        found = _select_targets(index, name)
    elif match == "prefix":
        found = [d for d in index["defs"] if d["name"].startswith(name)]
    else:
        found = list(index["by_name"].get(name, []))
    if kind != "any":
        found = [d for d in found if d["kind"] == kind]
    if language != "any":
        found = [d for d in found if d["language"] == language]
    found.sort(key=lambda d: (d["generated"], d["path"], d["start_line"]))
    page = found[offset:offset + limit]
    return {"symbols": page, "total": len(found), "truncated": offset + len(page) < len(found),
            "ambiguous": len(found) > 1 and match == "exact"}


def _find_references_in_index(index: dict[str, Any], symbol: str, limit: int = 100,
                              offset: int = 0, include_definitions: bool = True,
                              include_string_refs: bool = True) -> dict[str, Any]:
    targets = _select_targets(index, symbol)
    if not targets:
        return {"targets": [], "references": [], "total": 0, "truncated": False,
                "counts": {}, "excluded": {}}
    target_ids = {d["id"] for d in targets}
    name = targets[0]["name"]
    references: list[dict[str, Any]] = []
    excluded: dict[str, int] = {}

    def consider(file: dict[str, Any], ref: dict[str, Any], resolved: dict[str, Any]) -> None:
        confidence = resolved["confidence"]
        if confidence == "excluded" or (resolved["target_id"] and resolved["target_id"] not in target_ids
                                        and confidence == "exact"):
            reason = resolved["reason"] if confidence == "excluded" else "bound_to_other_definition"
            excluded[reason] = excluded.get(reason, 0) + 1
            return
        if confidence in {"name-only", "ambiguous"} and not (
                {d["id"] for d in index["by_name"].get(name, [])} & target_ids):
            excluded["bound_to_other_definition"] = excluded.get("bound_to_other_definition", 0) + 1
            return
        references.append({
            "path": file["path"], "line": ref["line"], "column": ref.get("column", 0),
            "kind": ref["kind"], "role": ref.get("role", ""), "enclosing": ref.get("enclosing", ""),
            "chain": ".".join(ref["chain"]) if ref.get("chain") else None,
            "confidence": confidence, "reason": resolved["reason"],
            "target_id": resolved["target_id"] if resolved["target_id"] in target_ids else None,
            "candidate_ids": sorted(target_ids)[:20] if confidence != "exact" else [],
            "language": file["language"],
        })

    if include_definitions:
        for target in targets:
            references.append({"path": target["path"], "line": target["start_line"], "column": 0,
                               "kind": "definition", "role": target["kind"], "enclosing": "",
                               "chain": target["qualified_name"], "confidence": "exact",
                               "reason": "definition", "target_id": target["id"],
                               "candidate_ids": [], "language": target["language"]})
    for file, imp in index["imports_by_name"].get(name, []):
        if True:
                base = _resolve_import_base(file, f"{imp['module']}.{name}" if imp["module"] else name,
                                            imp["level"])
                target = _exact(index, base) if base else None
                if target:
                    resolved = {"confidence": "exact", "target_id": target["id"], "reason": "import"}
                elif base and (base.rpartition(".")[0] in index["modules"] or imp["level"]):
                    resolved = {"confidence": "ambiguous", "target_id": None, "reason": "import_unresolved_in_repo"}
                else:
                    resolved = {"confidence": "excluded", "target_id": None, "reason": "external_import"}
                consider(file, {"line": imp["line"], "kind": "import", "role": "from_import",
                                "enclosing": imp["enclosing"], "chain": None}, resolved)
    for file, imp in index["imports_by_name"].get("*", []):
        base = _resolve_import_base(file, imp["module"], imp["level"])
        if base and any(d["module"] == base and "." not in d["qualified_name"]
                        and not d["name"].startswith("_") for d in targets):
            consider(file, {"line": imp["line"], "kind": "import", "role": "star_import",
                            "enclosing": imp["enclosing"], "chain": None},
                     {"confidence": "ambiguous", "target_id": None, "reason": "star_import"})
    for file, ref in index["effective_refs"].get(name, []):
        if ref["kind"] == "string" and not include_string_refs:
            continue
        consider(file, ref, _resolve_ref(index, file, ref))
    order = {"exact": 0, "name-only": 1, "ambiguous": 2}
    references.sort(key=lambda r: (order[r["confidence"]], r["path"], r["line"], r["column"]))
    counts: dict[str, int] = {}
    for ref in references:
        counts[ref["confidence"]] = counts.get(ref["confidence"], 0) + 1
        counts[ref["kind"]] = counts.get(ref["kind"], 0) + 1
    page = references[offset:offset + limit]
    jvm_targets = sorted({d["language"] for d in targets if d["language"] != "python"})
    return {"targets": targets, "references": page, "total": len(references),
            "truncated": offset + len(page) < len(references), "counts": counts,
            "excluded": excluded, "unsupported_languages": jvm_targets}


def _render_repo_map(index: dict[str, Any], focus: str = "", maximum_chars: int = 6_000) -> dict[str, Any]:
    """Budgeted text map (characters, not model tokens). Generated/vendor
    files are excluded; focus terms boost path and symbol matches."""
    budget = max(500, min(maximum_chars, 20_000))
    terms = [t for t in re.split(r"[^A-Za-z0-9_./-]+", focus.lower()) if t]
    focus_is_test = any("test" in t for t in terms)
    scored: list[tuple[int, str, dict[str, Any]]] = []
    excluded_generated = 0
    for file in index["files"].values():
        if file["generated"]:
            excluded_generated += 1
            continue
        path_lower = file["path"].lower()
        score = 0
        for term in terms:
            if term in path_lower:
                score += 40
            score += 25 * sum(1 for d in file["defs"] if term in d["name"].lower())
            if any(term in r["name"].lower() for r in file["record"]["refs"]) or \
                    any(term in i["imported"].lower() for i in file["record"]["imports"]):
                score += 15
        inbound = sum(min(index["ref_name_counts"].get(d["name"], 0), 20) for d in file["defs"])
        score += min(inbound, 30) + min(len(file["defs"]), 20)
        if Path(file["path"]).name.lower() in {"main.py", "__main__.py", "manage.py", "mainactivity.kt"}:
            score += 15
        if not focus_is_test and ("test" in path_lower or path_lower.startswith("tests/")):
            score -= 25
        scored.append((-score, file["path"], file))
    scored.sort(key=lambda item: (item[0], item[1]))
    lines: list[str] = []
    used = 0
    included = 0
    for _, _, file in scored:
        shown = [d for d in file["defs"] if d["kind"] != "variable"]
        header = f"{file['path']} ({file['language']}, {len(shown)} symbols)"
        symbols = sorted(shown, key=lambda d: d["start_line"])[:12]
        block = [header] + [f"  {d['kind']} {d['qualified_name']}:{d['start_line']}"
                            + (" ~" if d["approximate"] else "") for d in symbols]
        if len(shown) > len(symbols):
            block.append(f"  ... {len(shown) - len(symbols)} more")
        block_text = "\n".join(block)
        if used + len(block_text) + 1 > budget:
            if included == 0:  # always emit something within budget
                block_text = block_text[:budget]
                lines.append(block_text)
                used = len(block_text)
                included = 1
            continue
        lines.append(block_text)
        used += len(block_text) + 1
        included += 1
    text = "\n".join(lines)[:budget]
    return {"map": text, "characters": len(text), "maximum_chars": budget,
            "files_included": included, "files_total": len(scored),
            "excluded_generated_files": excluded_generated,
            "truncated": included < len(scored), "focus": focus,
            "legend": "~ = approximate (regex outline, Kotlin/Java)"}


def _attach_ref_context(references: list[dict[str, Any]], texts: dict[str, str],
                        detail: str) -> None:
    """Add masked preview/context in place. texts: {path: masked source}.
    summary = none, evidence = match line, full = +/-3 lines (bounded)."""
    if detail == "summary":
        return
    radius = 0 if detail == "evidence" else 3
    for ref in references:
        text = texts.get(ref["path"])
        if text is None:
            ref["preview_unavailable"] = True
            continue
        lines = text.splitlines()
        number = ref["line"]
        if not 1 <= number <= len(lines):
            ref["preview_unavailable"] = True
            continue
        ref["preview"] = lines[number - 1][:500]
        if radius:
            start, end = max(1, number - radius), min(len(lines), number + radius)
            ref["context_start"], ref["context_end"] = start, end
            ref["context"] = "\n".join(lines[start - 1:end])[:4_000]


def _git_blob_key(data: bytes, oid_length: int = 40) -> str:
    """Blob OID the content will have once committed, so a dirty file and
    its later committed form share one cache entry."""
    digest = hashlib.sha256() if oid_length == 64 else hashlib.sha1()
    digest.update(f"blob {len(data)}\0".encode())
    digest.update(data)
    return digest.hexdigest()


def _symbol_inventory(project: ProjectName, resolved_ref: str) -> dict[str, Any]:
    """One git call for a ref (ls-tree -r -l -z: mode type oid size<TAB>path),
    two for the working tree (ls-files -s -z + status --porcelain -z).
    Returns {entries, fingerprint, skipped} or {error}. Dirty tracked files
    are keyed by content hash; clean files by their index blob OID."""
    skipped = {"sensitive": 0, "symlink_or_submodule": 0, "too_large": 0, "deleted": 0, "unsupported": 0}
    entries: list[dict[str, Any]] = []

    def accept(path: str, mode: str, oid: str, size: int | None) -> None:
        language = SYMBOL_LANGUAGES.get(Path(path).suffix.lower())
        if language is None:
            skipped["unsupported"] += 1
            return
        if not path or Path(path).is_absolute() or ".." in Path(path).parts or ".git" in Path(path).parts:
            skipped["unsupported"] += 1
            return
        if is_sensitive_path(path):
            skipped["sensitive"] += 1
            return
        if mode == "120000" or not re.fullmatch(r"[0-9a-f]{40,64}", oid or ""):
            skipped["symlink_or_submodule"] += 1
            return
        if size is not None and size > SYMBOL_MAX_FILE_BYTES:
            skipped["too_large"] += 1
            return
        entries.append({"path": path, "mode": mode, "oid": oid, "size": size,
                        "language": language, "content_key": oid, "dirty": False})

    if resolved_ref:
        result = run_git(project, ["ls-tree", "-r", "-l", "-z", resolved_ref],
                         output_limit=4_000_000)
        if not result.get("ok"):
            return {"error": result.get("error") or "Could not list tree"}
        if result.get("truncated"):
            return {"error": "Tracked-file inventory is incomplete", "truncated": True}
        for record in result["output"].split("\x00"):
            if not record or "\t" not in record:
                continue
            meta, path = record.split("\t", 1)
            fields = meta.split()
            if len(fields) != 4 or fields[1] != "blob":
                skipped["symlink_or_submodule"] += 1
                continue
            accept(path, fields[0], fields[2],
                   int(fields[3]) if fields[3].isdigit() else None)
    else:
        listed = run_git(project, ["ls-files", "-s", "-z"], output_limit=4_000_000)
        if not listed.get("ok"):
            return {"error": listed.get("error") or "Could not list tracked files"}
        if listed.get("truncated"):
            return {"error": "Tracked-file inventory is incomplete", "truncated": True}
        status = run_git(project, ["status", "--porcelain=v1", "-z", "--untracked-files=all"],
                         output_limit=4_000_000)
        if not status.get("ok"):
            return {"error": status.get("error") or "Could not read status"}
        dirty: set[str] = set()
        deleted: set[str] = set()
        untracked: set[str] = set()
        fields = [f for f in status["output"].split("\x00") if f]
        index = 0
        while index < len(fields):
            record = fields[index]
            index += 1
            if len(record) < 4:
                continue
            code, path = record[:2], record[3:]
            if "R" in code or "C" in code:
                index += 1  # -z rename/copy: next field is the original path
            if code == "??":
                untracked.add(path)
            elif "D" in code:
                deleted.add(path)
            elif code.strip():
                dirty.add(path)
        for record in listed["output"].split("\x00"):
            if not record or "\t" not in record:
                continue
            meta, path = record.split("\t", 1)
            parts = meta.split()
            if len(parts) != 3:
                continue
            if path in deleted:
                skipped["deleted"] += 1
                continue
            accept(path, parts[0], parts[1], None)
            if entries and entries[-1]["path"] == path and path in dirty:
                entries[-1]["dirty"] = True
        # Untracked (non-ignored) source files have no index OID yet:
        # key them by content hash like dirty tracked files so a new
        # module/test is indexed before its first commit.  Placeholder
        # OID only sets hash length; accept() applies language/sensitive
        # rules and reading re-checks symlink/size.
        for path in sorted(untracked):
            accept(path, "100644", "0" * 40, None)
            if entries and entries[-1]["path"] == path:
                entries[-1]["dirty"] = True
                entries[-1]["untracked"] = True
    if len(entries) > SYMBOL_MAX_FILES:
        return {"error": f"Too many source files to index ({len(entries)} > {SYMBOL_MAX_FILES})",
                "truncated": True}
    entries.sort(key=lambda e: e["path"])
    return {"entries": entries, "skipped": skipped}


def _symbol_worktree_bytes(project: ProjectName, path: str) -> bytes:
    config = PROJECTS.get(project)
    if config is None:
        raise ValueError("Unknown project")
    root = config["path"].resolve()
    candidate = root / path
    if any(part.is_symlink() for part in [candidate, *candidate.parents]
           if part != root and root in part.parents):
        raise ValueError("Symbolic links are not readable")
    candidate = candidate.resolve()
    if root not in candidate.parents or not candidate.is_file():
        raise ValueError("File is not tracked or does not exist")
    if candidate.stat().st_size > SYMBOL_MAX_FILE_BYTES:
        raise ValueError("File is too large")
    data = candidate.read_bytes()
    if len(data) > SYMBOL_MAX_FILE_BYTES:
        raise ValueError("File is too large")
    return data


def _symbol_blob_bytes(project: ProjectName, oids: list[str]) -> dict[str, bytes]:
    """Batch-read verified blob OIDs from ls-tree (never caller paths) with
    one `git cat-file --batch` process; raw blobs, no filters/hooks."""
    config = PROJECTS.get(project)
    if config is None:
        raise ValueError("Unknown project")
    if any(not re.fullmatch(r"[0-9a-f]{40,64}", oid) for oid in oids):
        raise ValueError("Invalid blob id")
    result = subprocess.run(
        ["git", "-C", str(config["path"]), "cat-file", "--batch"],
        input=("\n".join(oids) + "\n").encode(), stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=30, check=False, shell=False,
        env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
             "HOME": str(ROOT), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
             "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "0"})
    if result.returncode:
        raise ValueError("Blob batch read failed")
    out, blobs, position = result.stdout, {}, 0
    for oid in oids:
        newline = out.index(b"\n", position)
        header = out[position:newline].decode("ascii", "replace").split()
        if len(header) != 3 or header[0] != oid or header[1] != "blob" or not header[2].isdigit():
            raise ValueError("Unexpected cat-file output")
        size = int(header[2])
        start = newline + 1
        blobs[oid] = out[start:start + size]
        if len(blobs[oid]) != size:
            raise ValueError("Truncated blob")
        position = start + size + 1  # trailing newline after each blob
    return blobs


def _symbol_cache_put(key: tuple[str, str], record: dict[str, Any]) -> None:
    global _SYMBOL_FILE_CACHE_RECORDS
    records = (len(record["defs"]) + len(record["refs"]) + len(record["imports"])
               + len(record.get("literals", [])))
    old = _SYMBOL_FILE_CACHE.pop(key, None)
    if old is not None:
        _SYMBOL_FILE_CACHE_RECORDS -= (len(old["defs"]) + len(old["refs"])
                                      + len(old["imports"])
                                      + len(old.get("literals", [])))
    _SYMBOL_FILE_CACHE[key] = record
    _SYMBOL_FILE_CACHE_RECORDS += records
    while len(_SYMBOL_FILE_CACHE) > SYMBOL_FILE_CACHE_MAX_ENTRIES \
            or _SYMBOL_FILE_CACHE_RECORDS > SYMBOL_FILE_CACHE_MAX_RECORDS:
        _, evicted = _SYMBOL_FILE_CACHE.popitem(last=False)
        _SYMBOL_FILE_CACHE_RECORDS -= (
            len(evicted["defs"]) + len(evicted["refs"])
            + len(evicted["imports"]) + len(evicted.get("literals", [])))


# Persistent per-file symbol cache: a cold process (every restart /
# update) used to re-parse the whole tree -- measured repo_map cold
# 17.67s wall / ~14.5s server vs 3.25s warm on dv-moory.  Parse
# records are path-independent and keyed by blob SHA, so they cache
# safely on disk exactly like the affected-tests light records.
# Isolated per project (no cross-project leakage), byte-capped, and
# a corrupt entry is deleted and rebuilt, never trusted.
SYMBOL_DISK_CACHE_VERSION = 1
SYMBOL_DISK_CACHE_MAX_BYTES = 32 * 1024 * 1024
SYMBOL_DISK_CACHE_MAX_RECORD_BYTES = 4 * 1024 * 1024


def _symbol_disk_dir(project: str) -> Path | None:
    if not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", project or ""):
        return None
    return ROOT / "state/symbol-cache" / project


def _symbol_record_clean(raw: Any) -> dict[str, Any] | None:
    """Validate a cached parse record's shape before trusting it."""
    if not isinstance(raw, dict):
        return None
    clean: dict[str, Any] = {}
    for key, cap in (("defs", 20_000), ("imports", 20_000),
                     ("refs", SYMBOL_MAX_REFS_PER_FILE),
                     ("literals", 20_000)):
        value = raw.get(key)
        if not isinstance(value, list) or len(value) > cap or \
                not all(isinstance(item, dict) for item in value):
            return None
        clean[key] = value
    if not all(isinstance(d.get("name"), str)
               and isinstance(d.get("qualified_name"), str)
               and isinstance(d.get("kind"), str) for d in clean["defs"]):
        return None
    if not all(isinstance(r.get("name"), str) for r in clean["refs"]):
        return None
    if not all(isinstance(i.get("imported"), str)
               for i in clean["imports"]):
        return None
    scopes = raw.get("scopes")
    if not isinstance(scopes, dict) or len(scopes) > 20_000 or \
            not all(isinstance(k, str) and isinstance(v, dict)
                    for k, v in scopes.items()):
        return None
    clean["scopes"] = scopes
    error = raw.get("error")
    if error is not None and not isinstance(error, dict):
        return None
    clean["error"] = error
    clean["truncated"] = bool(raw.get("truncated"))
    package = raw.get("package")
    if package is not None:
        if not isinstance(package, str) or len(package) > 300:
            return None
        clean["package"] = package
    return clean


def _symbol_disk_path(project: str, content_key: str,
                      language: str) -> Path | None:
    directory = _symbol_disk_dir(project)
    if directory is None \
            or not re.fullmatch(r"[0-9a-f]{40,64}", content_key or "") \
            or language not in SYMBOL_LANGUAGES.values():
        return None
    return directory / (f"v{SYMBOL_DISK_CACHE_VERSION}-"
                        f"{content_key}-{language}.json")


def _symbol_disk_get(project: str, content_key: str,
                     language: str) -> dict[str, Any] | None:
    path = _symbol_disk_path(project, content_key, language)
    if path is None:
        return None
    try:
        if path.is_symlink() \
                or path.stat().st_size > SYMBOL_DISK_CACHE_MAX_RECORD_BYTES:
            raise ValueError("oversized cache entry")
        envelope = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(envelope, dict) \
                or envelope.get("v") != SYMBOL_DISK_CACHE_VERSION \
                or envelope.get("key") != content_key \
                or envelope.get("language") != language:
            raise ValueError("cache envelope mismatch")
        record = _symbol_record_clean(envelope.get("record"))
        if record is None:
            raise ValueError("cache record shape invalid")
        return record
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        # Corrupt cache is rebuilt, never trusted and never fatal.
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        return None


def _symbol_disk_put(project: str, content_key: str, language: str,
                     record: dict[str, Any]) -> None:
    """Best-effort atomic write; a cache failure never fails indexing."""
    path = _symbol_disk_path(project, content_key, language)
    if path is None:
        return
    try:
        payload = json.dumps(
            {"v": SYMBOL_DISK_CACHE_VERSION, "key": content_key,
             "language": language, "record": record},
            ensure_ascii=False)
        if len(payload.encode("utf-8")) \
                > SYMBOL_DISK_CACHE_MAX_RECORD_BYTES:
            return
        directory = path.parent
        if directory.is_symlink() or directory.parent.is_symlink():
            return
        directory.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        directory.mkdir(mode=0o700, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(directory), prefix=".tmp-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
    except (OSError, ValueError, TypeError):
        pass


def _symbol_disk_prune(project: str) -> None:
    """Byte cap per project: oldest entries go first."""
    directory = _symbol_disk_dir(project)
    if directory is None:
        return
    try:
        entries = []
        total = 0
        for entry in directory.iterdir():
            if entry.is_symlink() or not entry.is_file():
                continue
            if entry.name.startswith(".tmp-"):
                if time.time() - entry.stat().st_mtime > 3600:
                    entry.unlink(missing_ok=True)
                continue
            if not entry.name.endswith(".json"):
                continue
            size = entry.stat().st_size
            entries.append((entry.stat().st_mtime, size, entry))
            total += size
        entries.sort(key=lambda item: item[0])
        for _, size, entry in entries:
            if total <= SYMBOL_DISK_CACHE_MAX_BYTES:
                break
            entry.unlink(missing_ok=True)
            total -= size
    except OSError:
        pass


def _get_symbol_index_inner(project: ProjectName, ref: str, deadline: float) -> dict[str, Any]:
    """{index, meta} or {error,...}. Working-tree builds re-check the
    inventory fingerprint once, so a concurrent edit cannot silently mix
    two snapshots; a resolved ref is immutable and needs no re-check."""
    if PROJECTS.get(project) is None:
        return {"error": "Unknown project", "error_code": "unknown_project"}
    ref_ok, resolved_ref = resolve_read_ref(project, ref)
    if not ref_ok:
        return {"error": resolved_ref, "error_code": "unknown_ref"}
    for _attempt in range(2):
        if _cancel_requested() or time.monotonic() > deadline:
            return {"error": "Symbol indexing exceeded its deadline; retry",
                    "error_code": "symbol_timeout", "retryable": True}
        inventory = _symbol_inventory(project, resolved_ref)
        if "error" in inventory:
            return {"error": inventory["error"], "error_code": "inventory_incomplete",
                    "truncated": bool(inventory.get("truncated"))}
        entries = inventory["entries"]
        # Dirty files: hash current bytes now; the hash is the cache key.
        dirty_bytes: dict[str, bytes] = {}
        dirty_total = 0
        try:
            for entry in entries:
                if entry["dirty"]:
                    if _cancel_requested() or time.monotonic() > deadline:
                        return {"error": "Symbol indexing exceeded its deadline; retry",
                                "error_code": "symbol_timeout", "retryable": True}
                    data = _symbol_worktree_bytes(project, entry["path"])
                    dirty_total += len(data)
                    if dirty_total > SYMBOL_MAX_TOTAL_BYTES:
                        return {"error": "Source tree too large to index",
                                "error_code": "index_too_large", "truncated": True}
                    dirty_bytes[entry["path"]] = data
                    entry["content_key"] = _git_blob_key(data, len(entry["oid"]))
                    entry["size"] = len(data)
        except (ValueError, OSError) as error:
            return {"error": redact_github_text(str(error))[:500], "error_code": "source_unavailable"}
        fingerprint = hashlib.sha256("\n".join(
            f"{e['path']}\t{e['mode']}\t{e['content_key']}" for e in entries).encode()).hexdigest()
        cache_key = (project, resolved_ref, fingerprint)
        with SYMBOL_CACHE_LOCK:
            cached = _SYMBOL_INDEX_CACHE.get(cache_key)
            if cached is not None:
                _SYMBOL_INDEX_CACHE.move_to_end(cache_key)
        meta = {"resolved_ref": resolved_ref or None, "scope": "ref" if resolved_ref else "working_tree_tracked",
                "index_fingerprint": fingerprint, "files_indexed": len(entries),
                "skipped": inventory["skipped"]}
        if cached is not None:
            return {"index": cached, "meta": {**meta, "cache": {"index_hit": True,
                    "file_hits": len(entries), "file_misses": 0,
                    "disk_hits": 0}}}
        total_bytes = sum(e["size"] or 0 for e in entries)
        if resolved_ref and total_bytes > SYMBOL_MAX_TOTAL_BYTES:
            return {"error": "Source tree too large to index", "error_code": "index_too_large",
                    "truncated": True}
        with SYMBOL_CACHE_LOCK:
            misses = [e for e in entries
                      if (e["content_key"], e["language"]) not in _SYMBOL_FILE_CACHE]
            hits = len(entries) - len(misses)
            # Snapshot hit records now: inserting this batch's misses
            # can evict older entries (a 300-file project exceeds the
            # record cap), and the build must not then KeyError on a
            # record it already had.
            hit_records = {}
            for entry in entries:
                key = (entry["content_key"], entry["language"])
                if key in _SYMBOL_FILE_CACHE:
                    _SYMBOL_FILE_CACHE.move_to_end(key)
                    hit_records[entry["path"]] = _SYMBOL_FILE_CACHE[key]
        # Persistent cache: a cold process loads parse records by
        # blob SHA instead of re-parsing the whole tree.
        disk_hits = 0
        if misses:
            still_missing = []
            for entry in misses:
                if _cancel_requested() or time.monotonic() > deadline:
                    return {"error": "Symbol indexing exceeded its deadline; retry",
                            "error_code": "symbol_timeout", "retryable": True}
                record = _symbol_disk_get(
                    project, entry["content_key"], entry["language"])
                if record is None:
                    still_missing.append(entry)
                else:
                    disk_hits += 1
                    hit_records[entry["path"]] = record
            misses = still_missing
            hits += disk_hits
            if disk_hits:
                with SYMBOL_CACHE_LOCK:
                    for entry in entries:
                        if entry["path"] in hit_records:
                            _symbol_cache_put(
                                (entry["content_key"], entry["language"]),
                                hit_records[entry["path"]])
        try:
            blob_bytes: dict[str, bytes] = {}
            if resolved_ref and misses:
                blob_bytes = _symbol_blob_bytes(project, [e["oid"] for e in misses])
            parsed: dict[str, dict[str, Any]] = {}
            fetched_bytes = 0
            for entry in misses:
                if _cancel_requested() or time.monotonic() > deadline:
                    return {"error": "Symbol indexing exceeded its deadline; retry",
                            "error_code": "symbol_timeout", "retryable": True}
                if resolved_ref:
                    data = blob_bytes[entry["oid"]]
                elif entry["path"] in dirty_bytes:
                    data = dirty_bytes[entry["path"]]
                else:
                    data = _symbol_worktree_bytes(project, entry["path"])
                fetched_bytes += len(data)
                if fetched_bytes > SYMBOL_MAX_TOTAL_BYTES:
                    return {"error": "Source tree too large to index",
                            "error_code": "index_too_large", "truncated": True}
                parsed[entry["path"]] = _parse_symbol_file(
                    entry["language"], data.decode("utf-8", "replace"))
        except (ValueError, OSError, subprocess.TimeoutExpired) as error:
            return {"error": redact_github_text(str(error))[:500], "error_code": "source_unavailable"}
        with SYMBOL_CACHE_LOCK:
            for entry in misses:
                _symbol_cache_put((entry["content_key"], entry["language"]), parsed[entry["path"]])
            for entry in entries:
                entry["record"] = parsed.get(entry["path"]) or hit_records[entry["path"]]
        for entry in misses:
            _symbol_disk_put(project, entry["content_key"],
                             entry["language"], parsed[entry["path"]])
        if misses:
            _symbol_disk_prune(project)
        # Assemble outside the shared cache lock: it is pure CPU over
        # this build's entries and previously blocked affected_tests
        # and every other symbol caller for its whole duration.
        index = _assemble_symbol_index(entries)
        with SYMBOL_CACHE_LOCK:
            _SYMBOL_INDEX_CACHE[cache_key] = index
            while len(_SYMBOL_INDEX_CACHE) > SYMBOL_INDEX_CACHE_MAX:
                _SYMBOL_INDEX_CACHE.popitem(last=False)
        if resolved_ref:
            return {"index": index, "meta": {**meta, "cache": {"index_hit": False,
                    "file_hits": hits, "file_misses": len(misses),
                    "disk_hits": disk_hits}}}
        # Working tree: confirm nothing changed while we read it.
        check = _symbol_inventory(project, "")
        if "error" not in check:
            check_entries = check["entries"]
            try:
                for entry in check_entries:
                    if entry["dirty"]:
                        entry["content_key"] = _git_blob_key(
                            _symbol_worktree_bytes(project, entry["path"]), len(entry["oid"]))
            except (ValueError, OSError):
                check_entries = []
            check_fingerprint = hashlib.sha256("\n".join(
                f"{e['path']}\t{e['mode']}\t{e['content_key']}" for e in check_entries).encode()).hexdigest()
            if check_fingerprint == fingerprint:
                return {"index": index, "meta": {**meta, "cache": {"index_hit": False,
                        "file_hits": hits, "file_misses": len(misses),
                        "disk_hits": disk_hits}}}
        with SYMBOL_CACHE_LOCK:
            _SYMBOL_INDEX_CACHE.pop(cache_key, None)
    return {"error": "Working tree changed during indexing; retry",
            "error_code": "source_changed", "retryable": True}


_SYMBOL_BUILD_LOCKS: dict[str, Any] = {}
_SYMBOL_BUILD_LOCKS_GUARD = threading.Lock()
_SYMBOL_DEADLINE_SECONDS = 20.0


def _get_symbol_index(project: ProjectName, ref: str) -> dict[str, Any]:
    """Single-flight per project with a deadline.

    Two cold calls for the same project previously parsed the whole
    tree twice. Now the second waits (bounded by the deadline) and
    then normally hits the index cache; on timeout it gets a
    retryable error instead of piling up duplicate work.
    """
    if PROJECTS.get(project) is None:
        return {"error": "Unknown project", "error_code": "unknown_project"}
    with _SYMBOL_BUILD_LOCKS_GUARD:
        lock = _SYMBOL_BUILD_LOCKS.setdefault(project, _FairLock())
    # Park admission slots while queued behind the builder: a
    # waiter must not fill the heavy gate for other projects.
    with _parked_admission():
        acquired = lock.acquire(timeout=_SYMBOL_DEADLINE_SECONDS)
    if not acquired:
        return {"error": "Symbol indexing already running for this project; retry",
                "error_code": "symbol_busy", "retryable": True}
    try:
        # The build deadline starts after the wait: a waiter that
        # queued behind a near-deadline build must still get to use
        # the finished index cache instead of timing out on entry.
        deadline = time.monotonic() + _SYMBOL_DEADLINE_SECONDS
        return _get_symbol_index_inner(project, ref, deadline)
    finally:
        lock.release()


_SYMBOL_KINDS = {"any", "class", "interface", "object", "typealias", "function", "async_function",
                 "method", "async_method", "variable", "constant"}


@mcp.tool()
def find_symbol(project: ProjectName, name: str, kind: str = "any", match: str = "exact",
                language: str = "any", ref: str = "", limit: int = 50, offset: int = 0) -> dict:
    """Find symbol definitions repo-wide (Python AST exact; Kotlin/Java regex
    approximate, marked ~). Use before editing/renaming to locate every
    homonym; use search_tracked_code for text, code_outline for one file.
    name may be bare, dotted-qualified, or path::qualified. Read-only."""
    if not name or len(name) > 300 or kind not in _SYMBOL_KINDS or match not in {"exact", "prefix"} \
            or language not in {"any", "python", "kotlin", "java"} or offset < 0:
        return {"ok": False, "error": "Invalid symbol query", "error_code": "invalid_argument"}
    built = _get_symbol_index(project, ref)
    if "error" in built:
        return {"ok": False, **{k: v for k, v in built.items() if k != "index"}}
    result = _find_symbol_in_index(built["index"], name, kind, match, language,
                                   max(1, min(limit, 200)), offset)
    return {"ok": True, "project": project, "query": name, **built["meta"], **result,
            "parse_errors": built["index"]["parse_errors"][:20],
            "index_complete": not built["index"]["parse_errors"] and not built["meta"]["skipped"]["too_large"],
            "next_offset": offset + len(result["symbols"]) if result["truncated"] else None}


@mcp.tool()
def find_references(project: ProjectName, symbol: str, detail: Literal["summary", "evidence", "full"] = "summary",
                    ref: str = "", limit: int = 100, offset: int = 0,
                    include_definitions: bool = True, include_string_refs: bool = True) -> dict:
    """Find Python references to a symbol with explicit confidence:
    exact (import/alias/self/same-module proven), name-only (unique name,
    receiver unknown), ambiguous (homonyms/dynamic/string). Never rename or
    delete from name-only/ambiguous alone; check excluded counts too.
    symbol may be bare, dotted-qualified, or path::qualified to pick one
    homonym. Kotlin/Java references are not derived. Read-only."""
    if not symbol or len(symbol) > 300 or detail not in {"summary", "evidence", "full"} or offset < 0:
        return {"ok": False, "error": "Invalid symbol query", "error_code": "invalid_argument"}
    built = _get_symbol_index(project, ref)
    if "error" in built:
        return {"ok": False, **{k: v for k, v in built.items() if k != "index"}}
    result = _find_references_in_index(built["index"], symbol, max(1, min(limit, 300)), offset,
                                       include_definitions, include_string_refs)
    if detail != "summary" and result["references"]:
        texts: dict[str, str] = {}
        for path in sorted({r["path"] for r in result["references"]}):
            try:
                data, _, _ = _tracked_file_bytes(project, path, ref)
                texts[path] = _mask_sensitive_text(data.decode("utf-8"))[0]
            except (ValueError, OSError, UnicodeError, subprocess.TimeoutExpired):
                continue
        _attach_ref_context(result["references"], texts, detail)
    return {"ok": True, "project": project, "query": symbol, "detail": detail, **built["meta"],
            **result, "parse_errors": built["index"]["parse_errors"][:20],
            "index_complete": not built["index"]["parse_errors"] and not built["meta"]["skipped"]["too_large"],
            "next_offset": offset + len(result["references"]) if result["truncated"] else None,
            "warning": "Name-based Python references are approximate under dynamic dispatch; "
                       "exact means statically proven binding, not runtime proof."}


@mcp.tool()
def repo_map(project: ProjectName, focus: str = "", maximum_chars: int = 6_000,
             ref: str = "") -> dict:
    """Compact budgeted map of files and their symbols for orientation.
    focus (path or symbol terms) ranks matching files first; generated and
    vendor files are excluded. On-demand only; read exact ranges before
    editing. Read-only."""
    if len(focus) > 200:
        return {"ok": False, "error": "focus must be at most 200 characters",
                "error_code": "invalid_argument"}
    built = _get_symbol_index(project, ref)
    if "error" in built:
        return {"ok": False, **{k: v for k, v in built.items() if k != "index"}}
    return {"ok": True, "project": project, **built["meta"],
            "parse_errors": built["index"]["parse_errors"][:20],
            "index_complete": not built["index"]["parse_errors"] and not built["meta"]["skipped"]["too_large"],
            **_render_repo_map(built["index"], focus, maximum_chars)}

# --- Phase 2a: affected_tests (read-only test selection) -------------------
# Static Python import graph over the phase-1 AST index; repository code is
# parsed, never executed. Philosophy: a false positive (running an extra
# test) is cheap, a false negative (missing a failing test) is not, so every
# uncertainty expands the selection instead of narrowing it. Full CI stays
# the final gate; this selector is only a fast lane / explanation aid.
# Android/Go are out of scope: non-Python code changes expand to all tests.

AFFECTED_ALL_THRESHOLD = 0.70
_AFFECTED_GLOBAL_NAMES = {
    "pyproject.toml", "setup.py", "setup.cfg", "tox.ini", "pytest.ini",
    ".coveragerc", "conftest.py", "sitecustomize.py", "usercustomize.py",
    "requirements.lock", "uv.lock", "poetry.lock", "pipfile.lock",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock",
    "go.sum", "gemfile.lock", "composer.lock", "gradle.lockfile",
    "dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "package.json", "cargo.toml", "go.mod", ".gitattributes", ".gitignore",
    "makefile", "cmakelists.txt", "libs.versions.toml",
    "build.gradle", "build.gradle.kts", "settings.gradle",
    "settings.gradle.kts", "gradle.properties", "gradle-wrapper.properties",
    "test.sh",
}
_AFFECTED_DOC_SUFFIXES = {".md", ".rst", ".adoc", ".markdown"}
_AFFECTED_DYNAMIC_NAMES = {
    "eval", "exec", "__import__", "import_module", "spec_from_file_location",
    "SourceFileLoader", "load_module", "entry_points", "iter_entry_points",
    "load_entry_point", "runpy",
}
_AFFECTED_CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}
# Measured 2026-12-14: affected_tests on dv_bot (153 tests) exceeded
# the 30s proxy limit and even a docs-only change took ~9s, because
# the import graph was rebuilt on every call.  Cache it keyed by the
# symbol-index fingerprints + file inventory (Bazel-style content
# key: any content change changes the key, so no stale graph).
_AFFECTED_GRAPH_CACHE: OrderedDict[tuple, dict[str, Any]] = OrderedDict()
_AFFECTED_GRAPH_CACHE_MAX = 4

# Lightweight affected-only index.  Measured 2026-12-14 on a
# dv_bot-sized fixture (308 Python files, 153 tests, ~4.6 MB):
# the full symbol parse (defs/refs/scopes for find_references)
# costs ~5.8s CPU locally vs ~2.6s for the imports/literals/
# dynamic-marker record below, and moory.service runs with
# CPUQuota=25%, so the cold full parse alone exceeded the 30s
# proxy limit and every retry restarted from zero because the
# file cache was only populated after the whole batch parsed.
# The light record is cached per content key in memory and on
# disk (state/affected-cache, content-addressed like the graph
# cache), written as each file is parsed, so a cancelled or
# timed-out call still leaves progress and a post-update cold
# process reuses it.  Selection semantics are unchanged: the
# graph only ever read imports, string refs, literals and
# dynamic markers from the full record.
_AFFECTED_FILE_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_AFFECTED_FILE_CACHE_MAX = 4_096
_AFFECTED_INDEX_CACHE: OrderedDict[tuple, dict[str, Any]] = OrderedDict()
_AFFECTED_INDEX_CACHE_MAX = 8
_AFFECTED_LITERAL_SUFFIXES = {
    ".py", ".json", ".yaml", ".yml", ".toml", ".sql", ".sh",
    ".md", ".txt", ".html", ".css", ".js",
}

# Admission + deadline for heavy selection.  Measured 2026-12-14:
# repeated affected_tests calls that hit the 30s proxy cap kept
# running server-side (sync tool threads cannot be killed, and
# stateless/json MCP transport delivers no cancellation), piled up
# in the threadpool and burned the whole CPUQuota for ~14 CPU-min.
# One selection at a time (the service has a 25% CPU quota on a
# 2-core box), extra callers get a retryable busy error instead of
# queueing duplicate work, and every heavy loop checkpoints a
# 20s deadline plus anyio cancellation so a timed-out or cancelled
# call stops cooperatively and frees the gate.  Per-file cache
# progress is kept, so a retry after timeout resumes warm.
_AFFECTED_GATE = threading.BoundedSemaphore(1)
_AFFECTED_DEADLINE_SECONDS = 20.0
_AFFECTED_LOCAL = threading.local()


class _AffectedTimeout(Exception):
    """Selection exceeded its deadline or the caller cancelled."""


def _affected_checkpoint() -> None:
    deadline = getattr(_AFFECTED_LOCAL, "deadline", None)
    if deadline is not None and time.monotonic() >= deadline:
        raise _AffectedTimeout
    # Only inside a gated selection on a worker thread: calling
    # check_cancelled from the main thread (direct/test calls)
    # blocks in anyio 4.16 and hung CI for the full 15 minutes.
    if (deadline is not None and _anyio_from_thread is not None
            and threading.current_thread()
            is not threading.main_thread()):
        try:
            _anyio_from_thread.check_cancelled()
        except Exception as error:  # noqa: BLE001 - classify below
            if type(error).__name__ in {"CancelledError",
                                        "CancelScopeCancelled"}:
                raise _AffectedTimeout from None
            # Not an anyio worker thread (direct/test calls): the
            # deadline above is the cancellation mechanism there.
        except BaseException as error:  # CancelledError is one
            if type(error).__name__ in {"CancelledError",
                                        "CancelScopeCancelled"}:
                raise _AffectedTimeout from None
            raise


def _parse_affected_file(text: str) -> dict[str, Any]:
    """Imports + path literals + string/dynamic refs only.

    Same shapes the graph reads from a full symbol record, without
    defs, scopes or per-name references.  Docstrings are prose,
    not references, exactly as in _parse_python_symbols.
    """
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError) as error:
        return {"imports": [], "literals": [], "refs": [],
                "error": {"line": getattr(error, "lineno", None),
                          "error": str(error)[:300]}}
    imports: list[dict[str, Any]] = []
    literals: list[dict[str, Any]] = []
    refs: list[dict[str, Any]] = []
    docstrings: set[int] = set()
    stack: list[ast.AST] = [tree]
    visited = 0
    while stack:
        node = stack.pop()
        visited += 1
        if visited % 4096 == 0:
            _affected_checkpoint()
        kind = type(node)
        if kind in (ast.Module, ast.ClassDef, ast.FunctionDef,
                    ast.AsyncFunctionDef):
            body = node.body  # type: ignore[attr-defined]
            if body and isinstance(body[0], ast.Expr) \
                    and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                docstrings.add(id(body[0].value))
        elif kind is ast.Import:
            for alias in node.names:  # type: ignore[attr-defined]
                imports.append({"module": alias.name, "imported": "",
                                "level": 0})
            continue
        elif kind is ast.ImportFrom:
            for alias in node.names:  # type: ignore[attr-defined]
                imports.append({
                    "module": node.module or "",  # type: ignore[attr-defined]
                    "imported": alias.name,
                    "level": node.level})  # type: ignore[attr-defined]
            continue
        elif kind is ast.Constant:
            value = node.value  # type: ignore[attr-defined]
            if isinstance(value, str) and len(value) <= 300 \
                    and id(node) not in docstrings:
                suffix = "." + value.rsplit(".", 1)[-1].lower() \
                    if "." in value else ""
                if ("/" in value or "\\" in value
                        or suffix in _AFFECTED_LITERAL_SUFFIXES) \
                        and len(literals) < 2_000:
                    literals.append({"value": value})
                if len(value) <= 200 and _SYMBOL_DOTTED_RE.match(value):
                    parts = value.split(".")
                    refs.append({"name": parts[-1], "kind": "string",
                                 "chain": parts})
            continue
        elif kind is ast.Name:
            if node.id in _AFFECTED_DYNAMIC_NAMES \
                    or node.id == "subprocess":  # type: ignore[attr-defined]
                refs.append({"name": node.id, "kind": "name",  # type: ignore[attr-defined]
                             "chain": [node.id]})  # type: ignore[attr-defined]
            continue
        elif kind is ast.Attribute:
            if node.attr in _AFFECTED_DYNAMIC_NAMES:  # type: ignore[attr-defined]
                refs.append({"name": node.attr, "kind": "name",  # type: ignore[attr-defined]
                             "chain": [node.attr]})  # type: ignore[attr-defined]
        for field in node._fields:
            child = getattr(node, field)
            if type(child) is list:
                for item in child:
                    if isinstance(item, ast.AST):
                        stack.append(item)
            elif isinstance(child, ast.AST):
                stack.append(child)
    return {"imports": imports, "literals": literals, "refs": refs,
            "error": None}


def _affected_record_clean(raw: Any) -> dict[str, Any] | None:
    """Validate a disk-cached record; anything off-shape is a miss."""
    if not isinstance(raw, dict):
        return None
    imports, literals, refs = (raw.get("imports"), raw.get("literals"),
                               raw.get("refs"))
    if not (isinstance(imports, list) and len(imports) <= 10_000
            and isinstance(literals, list) and len(literals) <= 2_000
            and isinstance(refs, list) and len(refs) <= 10_000):
        return None
    clean_imports = []
    for imp in imports:
        if not isinstance(imp, dict) \
                or not isinstance(imp.get("module"), str) \
                or len(imp["module"]) > 300 \
                or not isinstance(imp.get("imported"), str) \
                or len(imp["imported"]) > 200 \
                or not isinstance(imp.get("level"), int) \
                or not 0 <= imp["level"] <= 20:
            return None
        clean_imports.append({"module": imp["module"],
                              "imported": imp["imported"],
                              "level": imp["level"]})
    clean_literals = []
    for literal in literals:
        if not isinstance(literal, dict) \
                or not isinstance(literal.get("value"), str) \
                or len(literal["value"]) > 300:
            return None
        clean_literals.append({"value": literal["value"]})
    clean_refs = []
    for ref in refs:
        chain = ref.get("chain") if isinstance(ref, dict) else None
        if not isinstance(ref, dict) \
                or not isinstance(ref.get("name"), str) \
                or len(ref["name"]) > 200 \
                or ref.get("kind") not in {"string", "name"} \
                or not isinstance(chain, list) or len(chain) > 20 \
                or any(not isinstance(part, str) or len(part) > 200
                       for part in chain):
            return None
        clean_refs.append({"name": ref["name"], "kind": ref["kind"],
                           "chain": list(chain)})
    error = raw.get("error")
    if error is not None:
        if not isinstance(error, dict):
            return None
        error = {"line": error.get("line")
                 if isinstance(error.get("line"), int) else None,
                 "error": str(error.get("error", ""))[:300]}
    return {"imports": clean_imports, "literals": clean_literals,
            "refs": clean_refs, "error": error}


def _affected_cache_dir() -> Path:
    return ROOT / "state/affected-cache"


def _affected_disk_get(content_key: str) -> dict[str, Any] | None:
    if not re.fullmatch(r"[0-9a-f]{40,64}", content_key or ""):
        return None
    try:
        path = _affected_cache_dir() / f"{content_key}.json"
        if path.is_symlink() or path.stat().st_size > 512_000:
            return None
        return _affected_record_clean(
            json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return None


def _affected_disk_put(content_key: str, record: dict[str, Any]) -> None:
    """Best-effort atomic write; a cache failure never fails selection."""
    if not re.fullmatch(r"[0-9a-f]{40,64}", content_key or ""):
        return
    try:
        directory = _affected_cache_dir()
        if directory.is_symlink():
            return
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        payload = json.dumps(record, ensure_ascii=False)
        if len(payload) > 512_000:
            return
        tmp = directory / f".{content_key}.{os.getpid()}." \
                          f"{threading.get_ident()}.tmp"
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, directory / f"{content_key}.json")
    except OSError:
        pass


def _affected_disk_prune() -> None:
    try:
        directory = _affected_cache_dir()
        entries = [entry for entry in directory.iterdir()
                   if entry.name.endswith(".json") and not entry.is_symlink()]
        excess = len(entries) - _AFFECTED_FILE_CACHE_MAX
        if excess > 0:
            entries.sort(key=lambda entry: entry.stat().st_mtime)
            for entry in entries[:excess]:
                entry.unlink(missing_ok=True)
    except OSError:
        pass


def _get_affected_index(project: ProjectName, ref: str) -> dict[str, Any]:
    """Light {index, meta} for affected_tests; see _parse_affected_file.

    Mirrors _get_symbol_index inventory/fingerprint/re-check rules,
    but Python-only and with per-file disk caching so cold starts
    after an update do not re-parse the whole project.
    """
    if PROJECTS.get(project) is None:
        return {"error": "Unknown project", "error_code": "unknown_project"}
    ref_ok, resolved_ref = resolve_read_ref(project, ref)
    if not ref_ok:
        return {"error": resolved_ref, "error_code": "unknown_ref"}
    for _attempt in range(2):
        _affected_checkpoint()
        inventory = _symbol_inventory(project, resolved_ref)
        if "error" in inventory:
            return {"error": inventory["error"],
                    "error_code": "inventory_incomplete",
                    "truncated": bool(inventory.get("truncated"))}
        entries = [entry for entry in inventory["entries"]
                   if entry["language"] == "python"]
        dirty_bytes: dict[str, bytes] = {}
        dirty_total = 0
        try:
            for entry in entries:
                if entry["dirty"]:
                    data = _symbol_worktree_bytes(project, entry["path"])
                    dirty_total += len(data)
                    if dirty_total > SYMBOL_MAX_TOTAL_BYTES:
                        return {"error": "Source tree too large to index",
                                "error_code": "index_too_large",
                                "truncated": True}
                    dirty_bytes[entry["path"]] = data
                    entry["content_key"] = _git_blob_key(
                        data, len(entry["oid"]))
                    entry["size"] = len(data)
        except (ValueError, OSError) as error:
            return {"error": redact_github_text(str(error))[:500],
                    "error_code": "source_unavailable"}
        fingerprint = hashlib.sha256("\n".join(
            f"{e['path']}\t{e['mode']}\t{e['content_key']}"
            for e in entries).encode()).hexdigest()
        cache_key = (project, resolved_ref, fingerprint)
        with SYMBOL_CACHE_LOCK:
            cached = _AFFECTED_INDEX_CACHE.get(cache_key)
            if cached is not None:
                _AFFECTED_INDEX_CACHE.move_to_end(cache_key)
        meta = {"resolved_ref": resolved_ref or None,
                "scope": "ref" if resolved_ref else "working_tree_tracked",
                "index_fingerprint": fingerprint,
                "files_indexed": len(entries),
                "skipped": inventory["skipped"]}
        if cached is not None:
            return {"index": cached, "meta": {**meta, "cache": {
                "index_hit": True, "file_hits": len(entries),
                "file_misses": 0}}}
        records: dict[str, dict[str, Any]] = {}
        misses: list[dict[str, Any]] = []
        disk_hits = 0
        with SYMBOL_CACHE_LOCK:
            for entry in entries:
                record = _AFFECTED_FILE_CACHE.get(entry["content_key"])
                if record is not None:
                    _AFFECTED_FILE_CACHE.move_to_end(entry["content_key"])
                    records[entry["path"]] = record
        for entry in entries:
            _affected_checkpoint()
            if entry["path"] in records:
                continue
            record = _affected_disk_get(entry["content_key"])
            if record is None:
                misses.append(entry)
            else:
                disk_hits += 1
                records[entry["path"]] = record
                with SYMBOL_CACHE_LOCK:
                    _AFFECTED_FILE_CACHE[entry["content_key"]] = record
                    while len(_AFFECTED_FILE_CACHE) > _AFFECTED_FILE_CACHE_MAX:
                        _AFFECTED_FILE_CACHE.popitem(last=False)
        if misses:
            _affected_disk_prune()
        try:
            blob_bytes: dict[str, bytes] = {}
            if resolved_ref and misses:
                blob_bytes = _symbol_blob_bytes(
                    project, [entry["oid"] for entry in misses])
            fetched_bytes = 0
            for entry in misses:
                _affected_checkpoint()
                if resolved_ref:
                    data = blob_bytes[entry["oid"]]
                elif entry["path"] in dirty_bytes:
                    data = dirty_bytes[entry["path"]]
                else:
                    data = _symbol_worktree_bytes(project, entry["path"])
                fetched_bytes += len(data)
                if fetched_bytes > SYMBOL_MAX_TOTAL_BYTES:
                    return {"error": "Source tree too large to index",
                            "error_code": "index_too_large",
                            "truncated": True}
                record = _parse_affected_file(data.decode("utf-8", "replace"))
                records[entry["path"]] = record
                # Cache immediately, not after the batch: if the
                # proxy gives up mid-build, the next call resumes
                # from here instead of re-parsing everything.
                with SYMBOL_CACHE_LOCK:
                    _AFFECTED_FILE_CACHE[entry["content_key"]] = record
                    while len(_AFFECTED_FILE_CACHE) > _AFFECTED_FILE_CACHE_MAX:
                        _AFFECTED_FILE_CACHE.popitem(last=False)
                _affected_disk_put(entry["content_key"], record)
        except (ValueError, OSError, subprocess.TimeoutExpired) as error:
            return {"error": redact_github_text(str(error))[:500],
                    "error_code": "source_unavailable"}
        files: dict[str, Any] = {}
        parse_errors: list[dict[str, Any]] = []
        for entry in entries:
            record = records[entry["path"]]
            if record.get("error"):
                parse_errors.append({"path": entry["path"],
                                     **record["error"]})
            files[entry["path"]] = {
                "path": entry["path"], "language": "python",
                "module": _symbol_module(entry["path"]),
                "is_init": Path(entry["path"]).name == "__init__.py",
                "content_key": entry["content_key"], "record": record,
            }
        index = {"files": files, "parse_errors": parse_errors}
        with SYMBOL_CACHE_LOCK:
            _AFFECTED_INDEX_CACHE[cache_key] = index
            while len(_AFFECTED_INDEX_CACHE) > _AFFECTED_INDEX_CACHE_MAX:
                _AFFECTED_INDEX_CACHE.popitem(last=False)
        cache_meta = {"index_hit": False,
                      "file_hits": len(entries) - len(misses),
                      "file_misses": len(misses), "disk_hits": disk_hits}
        if resolved_ref:
            return {"index": index, "meta": {**meta, "cache": cache_meta}}
        check = _symbol_inventory(project, "")
        if "error" not in check:
            check_entries = [entry for entry in check["entries"]
                             if entry["language"] == "python"]
            try:
                for entry in check_entries:
                    if entry["dirty"]:
                        entry["content_key"] = _git_blob_key(
                            _symbol_worktree_bytes(project, entry["path"]),
                            len(entry["oid"]))
            except (ValueError, OSError):
                check_entries = []
            check_fingerprint = hashlib.sha256("\n".join(
                f"{e['path']}\t{e['mode']}\t{e['content_key']}"
                for e in check_entries).encode()).hexdigest()
            if check_fingerprint == fingerprint:
                return {"index": index,
                        "meta": {**meta, "cache": cache_meta}}
        with SYMBOL_CACHE_LOCK:
            _AFFECTED_INDEX_CACHE.pop(cache_key, None)
    return {"error": "Working tree changed during indexing; retry",
            "error_code": "source_changed", "retryable": True}




def _affected_is_test_path(path: str) -> bool:
    name = Path(path).name.lower()
    return path.lower().endswith(".py") and (
        name.startswith("test_") or name.endswith(("_test.py", "_tests.py")))


def _affected_classify(path: str) -> str:
    """docs | global | conftest | test | python | unknown (expand)."""
    lower = path.lower()
    name = Path(lower).name
    if name == "conftest.py":
        return "conftest"
    if lower.startswith(".github/workflows/") or name in _AFFECTED_GLOBAL_NAMES \
            or (name.startswith("requirements") and name.endswith(".txt")) \
            or name.endswith(".lock"):
        return "global"
    if _affected_is_test_path(path):
        return "test"
    if lower.endswith(".py"):
        return "python"
    if Path(lower).suffix in _AFFECTED_DOC_SUFFIXES or name in {
            "license", "licence", "notice", "authors", "changelog"} \
            or (lower.startswith("docs/") and Path(lower).suffix in {".txt", ""}):
        return "docs"
    return "unknown"


def _affected_dynamic_markers(file: dict[str, Any]) -> set[str]:
    markers: set[str] = set()
    record = file["record"]
    for imp in record.get("imports", []):
        if imp.get("imported") in _AFFECTED_DYNAMIC_NAMES:
            markers.add("dynamic_import")
        if (imp.get("module") or "").split(".")[0] in {"importlib", "pkgutil", "runpy"} \
                and imp.get("imported"):
            markers.add("dynamic_import")
    for ref in record.get("refs", []):
        chain = ref.get("chain") or []
        name = ref.get("name", "")
        if ref.get("kind") == "string":
            continue
        if name in _AFFECTED_DYNAMIC_NAMES or (chain and chain[-1] in _AFFECTED_DYNAMIC_NAMES):
            markers.add("plugin_loading" if "entry_point" in name else "dynamic_import")
        if chain and chain[0] == "subprocess":
            markers.add("subprocess")
    return markers


def _affected_graph(indexes: list[dict[str, Any]],
                    all_files: set[str]) -> dict[str, Any]:
    """Union import/string/literal/name/conftest graph over base+head.

    Edge dependent -> dependency. Unioning both sides means deleting an
    import (or a whole file) cannot hide the old dependency.
    """
    files: dict[str, dict[str, Any]] = {}
    for index in indexes:
        for path, file in index["files"].items():
            if file.get("language") == "python":
                files.setdefault(path, file)
    # A path present on both sides keeps both records' edges (below), so
    # collect every record, not just the first.
    records: dict[str, list[dict[str, Any]]] = {}
    seen_records: set[int] = set()
    for index in indexes:
        for path, file in index["files"].items():
            # explicit_paths passes one index twice; identical record
            # objects must not be reprocessed (Bazel-style dedupe by
            # identity of the input, union semantics unchanged).
            if file.get("language") == "python" \
                    and id(file) not in seen_records:
                seen_records.add(id(file))
                records.setdefault(path, []).append(file)
    module_paths: dict[str, set[str]] = {}
    for index in indexes:
        for path, file in index["files"].items():
            if file.get("language") == "python" and file.get("module"):
                module_paths.setdefault(file["module"], set()).add(path)
    nodes = set(all_files) | set(files)
    edges: dict[str, dict[str, dict[str, str]]] = {}
    # Reverse indexes for path literals: suffix -> nodes and
    # basename -> nodes.  Matching a literal is then O(path parts),
    # not O(literals x files) with a Path() built per node.
    by_suffix: dict[str, list[str]] = {}
    by_basename: dict[str, list[str]] = {}
    for node in nodes:
        parts = node.split("/")
        for cut in range(len(parts)):
            by_suffix.setdefault("/".join(parts[cut:]), []).append(node)
        by_basename.setdefault(parts[-1], []).append(node)

    def add_edge(dependent: str, dependency: str, rule: str, confidence: str) -> None:
        if dependent == dependency or not dependency:
            return
        slot = edges.setdefault(dependent, {})
        old = slot.get(dependency)
        if old is None or _AFFECTED_CONFIDENCE_RANK[confidence] > \
                _AFFECTED_CONFIDENCE_RANK[old["confidence"]]:
            slot[dependency] = {"rule": rule, "confidence": confidence}

    def add_module(dependent: str, dotted: str | None, rule: str,
                   confidence: str) -> bool:
        """Edge to a module and its parent packages; True if any resolved."""
        if not dotted:
            return False
        parts = dotted.split(".")
        resolved = False
        for cut in range(len(parts), 0, -1):
            for path in module_paths.get(".".join(parts[:cut]), ()):
                add_edge(dependent, path, rule, confidence)
                resolved = True
        return resolved

    uncertain: dict[str, set[str]] = {}
    dynamic: dict[str, set[str]] = {}
    root_modules = {m.split(".")[0] for m in module_paths}
    for path, file_records in records.items():
        _affected_checkpoint()
        for file in file_records:
            markers = _affected_dynamic_markers(file)
            if markers:
                dynamic.setdefault(path, set()).update(markers)
            for imp in file["record"].get("imports", []):
                imported = imp.get("imported", "")
                if imported == "*":
                    targets = [_resolve_import_base(file, imp.get("module", ""),
                                                    imp.get("level", 0))]
                elif imported:
                    base = _resolve_import_base(file, imp.get("module", ""),
                                                imp.get("level", 0))
                    targets = [f"{base}.{imported}" if base else imported, base]
                else:
                    targets = [imp.get("module", "")]
                for target in targets:
                    if target and not add_module(path, target, "import", "high") \
                            and target.split(".")[0] in root_modules:
                        uncertain.setdefault(path, set()).add("unresolved_repo_import")
                if imp.get("level") and _resolve_import_base(
                        file, imp.get("module", ""), imp["level"]) is None:
                    uncertain.setdefault(path, set()).add("unresolved_relative_import")
            for ref in file["record"].get("refs", []):
                if ref.get("kind") == "string" and ref.get("chain"):
                    add_module(path, ".".join(ref["chain"]),
                               "string_reference", "medium")
            for literal in file["record"].get("literals", []):
                value = str(literal.get("value", "")).replace("\\", "/").strip()
                value = value[2:] if value.startswith("./") else value
                if not value or len(value) > 300:
                    continue
                if "/" in value:
                    clean = value.lstrip("/")
                    matches = set(by_suffix.get(clean, ()))
                    # value may carry a prefix the node lacks
                    # ("repo/pkg/a.py" for node "pkg/a.py").
                    vparts = clean.split("/")
                    for cut in range(1, len(vparts)):
                        suffix = "/".join(vparts[cut:])
                        if suffix in nodes:
                            matches.add(suffix)
                    for node in matches:
                        add_edge(path, node, "path_literal", "medium")
                elif "." in value:
                    matches = by_basename.get(value, [])
                    for node in matches:
                        add_edge(path, node, "path_literal",
                                 "medium" if len(matches) == 1 else "low")
            # Package __init__ runs when any submodule is imported.
            parts = path.split("/")[:-1]
            for cut in range(len(parts), 0, -1):
                init = "/".join([*parts[:cut], "__init__.py"])
                if init in files:
                    add_edge(path, init, "package_init", "high")
    # Name mapping foo.py <-> tests/test_foo.py (mirrored path preferred,
    # every same-stem candidate otherwise: homonyms expand, never narrow).
    by_stem: dict[str, list[str]] = {}
    for node in nodes:
        if node.lower().endswith(".py") and not _affected_is_test_path(node) \
                and Path(node).name != "__init__.py":
            by_stem.setdefault(Path(node).stem, []).append(node)
    for node in nodes:
        if not _affected_is_test_path(node):
            continue
        stem = Path(node).stem
        stem = stem[5:] if stem.startswith("test_") else \
            stem[:-5] if stem.endswith("_test") else stem[:-6]
        candidates = by_stem.get(stem, [])
        # Mirrored = same relative location with the tests/ prefix
        # removed (tests/pkg/test_a.py -> pkg/a.py, tests/test_a.py
        # -> a.py).  Any other same-stem file is a homonym: low.
        test_dir = node.rsplit("/", 1)[0] if "/" in node else ""
        if test_dir == "tests":
            mirror_dir = ""
        elif test_dir.startswith("tests/"):
            mirror_dir = test_dir[len("tests/"):]
        else:
            mirror_dir = test_dir
        mirror = f"{mirror_dir}/{stem}.py" if mirror_dir else f"{stem}.py"
        mirrored = [c for c in candidates if c == mirror]
        for candidate in candidates:
            add_edge(node, candidate, "name_mapping",
                     "medium" if candidate in mirrored or len(candidates) == 1
                     else "low")
        # pytest loads conftest.py from the test's directory and ancestors.
        parts = node.split("/")[:-1]
        for cut in range(len(parts), -1, -1):
            conftest = "/".join([*parts[:cut], "conftest.py"]) if cut else "conftest.py"
            if conftest in files or conftest in nodes:
                add_edge(node, conftest, "conftest", "high")
    reverse: dict[str, dict[str, dict[str, str]]] = {}
    for dependent, deps in edges.items():
        for dependency, meta in deps.items():
            slot = reverse.setdefault(dependency, {})
            old = slot.get(dependent)
            if old is None or _AFFECTED_CONFIDENCE_RANK[meta["confidence"]] > \
                    _AFFECTED_CONFIDENCE_RANK[old["confidence"]]:
                slot[dependent] = meta
    reverse_sorted = {node: sorted(deps.items())
                      for node, deps in reverse.items()}
    # Dynamic loaders: ONE multi-source BFS for the union of tests
    # reachable from any loader, with parent pointers. The old
    # per-loader BFS copied a via list per node per loader, and the
    # selector then re-walked every loader's dependents for every
    # changed path: quadratic on large projects (dv_bot bot.py
    # selection hit the 30s proxy cap). Each union test keeps one
    # representative loader (nearest); if that loader is the changed
    # path itself the selector skips the dynamic reason, because
    # closure(changed) already selects that test -- so the selected
    # set is exactly the old per-loader union, never narrower.
    graph_tests = {n for n in nodes if _affected_is_test_path(n)}
    loaders = sorted(loader for loader, markers in dynamic.items()
                     if markers & {"dynamic_import", "plugin_loading"})
    parent: dict[str, str | None] = {}
    source: dict[str, str] = {}
    queue: deque[str] = deque()
    for loader in loaders:
        if loader not in parent:
            parent[loader] = None
            source[loader] = loader
            queue.append(loader)
    while queue:
        node = queue.popleft()
        _affected_checkpoint()
        for dependent, _meta in reverse_sorted.get(node, []):
            if dependent in parent:
                continue
            parent[dependent] = node
            source[dependent] = source[node]
            queue.append(dependent)
    dynamic_union: list[tuple[str, str, list[str]]] = []
    for test in sorted(t for t in graph_tests if t in parent):
        via: list[str] = []
        node: str | None = test
        while node is not None:
            via.append(node)
            node = parent[node]
        via.reverse()
        if len(via) > 4:
            via = [via[0], via[1], "...", via[-1]]
        dynamic_union.append((test, source[test], via))
    return {"files": files, "nodes": nodes, "edges": edges, "reverse": reverse,
            "reverse_sorted": reverse_sorted,
            "dynamic_union": dynamic_union,
            "dynamic": dynamic, "uncertain": uncertain}


def _affected_tests_in_indexes(
        base_index: dict[str, Any], head_index: dict[str, Any],
        changed: list[dict[str, Any]],
        base_files: set[str] | None = None, head_files: set[str] | None = None,
        maximum_chars: int = 20_000, index_incomplete: bool = False,
        graph_key: tuple | None = None) -> dict[str, Any]:
    """Pure selector. changed: [{status, path, old_path?}]; statuses follow
    git name-status (A/M/D/R/C/T) or '?' for an explicit path list."""
    base_files = set(base_files) if base_files is not None else set(base_index["files"])
    head_files = set(head_files) if head_files is not None else set(head_index["files"])
    graph = None
    if graph_key is not None:
        with SYMBOL_CACHE_LOCK:
            graph = _AFFECTED_GRAPH_CACHE.get(graph_key)
            if graph is not None:
                _AFFECTED_GRAPH_CACHE.move_to_end(graph_key)
    if graph is None:
        graph = _affected_graph([base_index, head_index],
                                base_files | head_files)
        if graph_key is not None:
            with SYMBOL_CACHE_LOCK:
                _AFFECTED_GRAPH_CACHE[graph_key] = graph
                while len(_AFFECTED_GRAPH_CACHE) > _AFFECTED_GRAPH_CACHE_MAX:
                    _AFFECTED_GRAPH_CACHE.popitem(last=False)
    reverse, dynamic = graph["reverse"], graph["dynamic"]
    reverse_sorted = graph.get("reverse_sorted") or {
        n: sorted(d.items()) for n, d in reverse.items()}
    # Selectable tests exist at head; a changed test missing from the index
    # (untracked) is still selectable, a deleted one is not runnable.
    changed_paths = [c["path"] for c in changed if c.get("path")]
    deleted = {c["path"] for c in changed if c.get("status") == "D"}
    tests = sorted({p for p in head_files if _affected_is_test_path(p)}
                   | {p for p in changed_paths
                      if _affected_is_test_path(p) and p not in deleted})
    test_set = set(tests)
    selected: dict[str, list[dict[str, Any]]] = {}
    # Dedupe reasons by (changed_path, rule) in O(1): comparing whole
    # reason dicts (with long via lists) per select() call was a
    # quadratic hotspot when hundreds of dynamic loaders each
    # re-selected the same tests. A repeat with higher confidence
    # upgrades the stored reason, so confidence never drops.
    reason_index: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
    expansions: list[dict[str, Any]] = []
    uncertainties: list[dict[str, Any]] = []

    def select(test: str, changed_path: str, rule: str, confidence: str,
               via: list[str]) -> None:
        if test not in test_set:
            return
        if len(via) > 5:
            via = [via[0], via[1], "...", via[-1]]
        key = (changed_path, rule)
        known = reason_index.setdefault(test, {})
        old = known.get(key)
        if old is not None:
            if _AFFECTED_CONFIDENCE_RANK[confidence] > \
                    _AFFECTED_CONFIDENCE_RANK[old["confidence"]]:
                old["confidence"] = confidence
                old["via"] = via
            return
        reasons = selected.setdefault(test, [])
        if len(reasons) >= 5:
            return
        reason = {"changed_path": changed_path, "rule": rule,
                  "confidence": confidence, "via": via}
        reasons.append(reason)
        known[key] = reason

    def select_all(changed_path: str, rule: str, confidence: str = "low") -> None:
        expansions.append({"changed_path": changed_path, "rule": rule,
                           "scope": "all_tests"})
        for test in tests:
            select(test, changed_path, rule, confidence, [changed_path, test])

    def closure(start: str, changed_path: str) -> None:
        """Reverse transitive dependents of start, shortest path as reason.

        Parent pointers, not a copied via list per node: copying made
        closure O(nodes x path length) on deep/dense graphs. The via
        is rebuilt only for test nodes (and shortened in select()).
        """
        parent: dict[str, str | None] = {start: None}
        conf_of: dict[str, str] = {start: "high"}
        queue: deque[str] = deque([start])
        while queue:
            node = queue.popleft()
            _affected_checkpoint()
            path_conf = conf_of[node]
            for dependent, meta in reverse_sorted.get(node, []):
                if dependent in parent:
                    continue
                parent[dependent] = node
                # Confidence is the weakest edge on the path, not
                # just the last one (testmon/Bazel blast-radius
                # honesty: a low edge anywhere taints the reason).
                conf = meta["confidence"] if \
                    _AFFECTED_CONFIDENCE_RANK[meta["confidence"]] < \
                    _AFFECTED_CONFIDENCE_RANK[path_conf] else path_conf
                conf_of[dependent] = conf
                if dependent in test_set:
                    via: list[str] = []
                    cursor: str | None = dependent
                    while cursor is not None:
                        via.append(cursor)
                        cursor = parent[cursor]
                    via.reverse()
                    select(dependent, changed_path, meta["rule"],
                           conf, via)
                queue.append(dependent)

    # Dynamic-loader union precomputed once in the graph; fall back
    # to deriving it from a pre-union cached graph shape.
    dynamic_union = graph.get("dynamic_union")
    if dynamic_union is None:
        seen_tests: set[str] = set()
        dynamic_union = []
        for loader in sorted(graph.get("dynamic_dependents", {})):
            if loader in test_set and loader not in seen_tests:
                seen_tests.add(loader)
                dynamic_union.append((loader, loader, [loader]))
            for test, via in graph["dynamic_dependents"][loader]:
                if test not in seen_tests:
                    seen_tests.add(test)
                    dynamic_union.append((test, loader, via))
    uncertain_tests = [(holder, kinds)
                       for holder, kinds in sorted(graph["uncertain"].items())
                       if holder in test_set]
    parse_error_paths = {e["path"] for index in (base_index, head_index)
                         for e in index.get("parse_errors", [])}
    for entry in changed:
        for path in [entry.get("old_path"), entry.get("path")]:
            if not path:
                continue
            _affected_checkpoint()
            if is_sensitive_path(path):
                select_all("[sensitive]", "sensitive_path")
                continue
            kind = _affected_classify(path)
            if kind == "global":
                select_all(path, "global_config_or_lockfile")
                continue
            if kind == "conftest":
                directory = path.rsplit("/", 1)[0] if "/" in path else ""
                subtree = [t for t in tests
                           if not directory or t.startswith(directory + "/")]
                expansions.append({"changed_path": path, "rule": "conftest_subtree",
                                   "scope": f"{len(subtree)}_tests"})
                for test in subtree:
                    select(test, path, "conftest_subtree", "high", [path, test])
                closure(path, path)
                continue
            if kind == "docs":
                before = len(selected)
                closure(path, path)  # a test may literally read the doc
                if len(selected) == before:
                    expansions.append({"changed_path": path, "rule": "docs_only",
                                       "scope": "no_tests"})
                continue
            if kind == "unknown":
                before = {t: len(r) for t, r in selected.items()}
                closure(path, path)
                gained = any(len(r) > before.get(t, 0)
                             for t, r in selected.items())
                if not gained:
                    # Unknown data/config/code we cannot map: expand.
                    select_all(path, "unknown_file_expands")
                else:
                    expansions.append({"changed_path": path,
                                       "rule": "referenced_file",
                                       "scope": "referencing_tests"})
                continue
            # test or python source
            if path in parse_error_paths:
                select_all(path, "parse_error_expands")
                continue
            if kind == "test" and path not in deleted:
                select(path, path, "changed_test", "high", [path])
            closure(path, path)
            if Path(path).name == "__init__.py":
                package = path.rsplit("/", 1)[0] if "/" in path else ""
                for test in tests:
                    if package and test.startswith(package + "/"):
                        select(test, path, "package_init_subtree", "medium",
                               [path, test])
            markers = dynamic.get(path, set())
            if "plugin_loading" in markers:
                select_all(path, "plugin_loading_expands")
            elif markers:
                expansions.append({"changed_path": path,
                                   "rule": "dynamic_code_in_change",
                                   "scope": "dependents_low_confidence"})
                uncertainties.append({"path": path, "kind": sorted(markers)})
            # Files that load code dynamically may load this module through
            # a computed name the graph cannot see: they (and their test
            # dependents) are affected by any Python change. Walk the
            # graph's precomputed union once, not every loader's
            # dependents per changed path. Skipping the entry whose
            # representative loader is this path is safe: closure(path)
            # above already selected that test.
            if kind == "python":
                for test, loader, via in dynamic_union:
                    _affected_checkpoint()
                    if loader == path:
                        continue
                    select(test, path, "dynamic_loader_uncertainty", "low",
                           [path, *via])
                for holder, kinds in uncertain_tests:
                    select(holder, path, "unresolved_import_uncertainty",
                           "low", [path, holder])
                    uncertainties.append({"path": holder,
                                          "kind": sorted(kinds)})
    if index_incomplete and any(_affected_classify(p) in {"python", "test"}
                                for p in changed_paths):
        select_all("[index]", "index_incomplete_expands")
    # A parse error in any non-test Python file means its import
    # edges are missing from the graph, so a Python change could
    # reach tests through it invisibly: expand, never narrow.
    if parse_error_paths - test_set and any(
            _affected_classify(p) in {"python", "test"}
            for p in changed_paths):
        select_all("[index]", "parse_error_index_expands")
        uncertainties.append({"path": "[index]",
                              "kind": ["parse_error"]})
    if parse_error_paths & test_set:
        for test in sorted(parse_error_paths & test_set):
            select(test, test, "test_parse_error", "low", [test])
        uncertainties.append({"path": "[tests]", "kind": ["parse_error"]})
    total = len(tests)
    all_selected = total > 0 and len(selected) == total
    if total and not all_selected and len(selected) >= AFFECTED_ALL_THRESHOLD * total:
        expansions.append({"changed_path": "[selection]",
                           "rule": "threshold_exceeded", "scope": "all_tests"})
        for test in tests:
            if test not in selected:
                select(test, "[selection]", "threshold_exceeded", "low",
                       ["[selection]", test])
        all_selected = True
    rendered = []
    for test in sorted(selected):
        reasons = sorted(selected[test],
                         key=lambda r: -_AFFECTED_CONFIDENCE_RANK[r["confidence"]])
        rendered.append({"path": test, "confidence": reasons[0]["confidence"],
                         "reasons": reasons})
    result: dict[str, Any] = {
        "ok": True, "language_scope": "python",
        "changed_paths": sorted({p for p in changed_paths
                                 if not is_sensitive_path(p)}),
        "filtered_sensitive_changed": sum(
            1 for p in changed_paths if is_sensitive_path(p)),
        "total_tests": total, "selected_count": len(rendered),
        "all_tests_selected": all_selected,
        "selection_ratio": round(len(rendered) / total, 4) if total else 0.0,
        "threshold": AFFECTED_ALL_THRESHOLD,
        "selected_tests": rendered, "expansions": expansions,
        "uncertainties": uncertainties,
        "deleted_tests": sorted(p for p in deleted if _affected_is_test_path(p)),
        "truncated": False, "budget_truncated": False, "omitted_selected": 0,
        "note": "Static selection only; full CI remains the final gate. "
                "Uncertainty expands the selection, never narrows it.",
    }
    # Runnable selector chunks for run_tests (max 64 per job):
    # selection and execution must speak the same test definition.
    def _chunks(items: list[dict[str, Any]]) -> tuple[list, list]:
        runnable, other = [], []
        for item in items:
            name = item["path"].rsplit("/", 1)[-1]
            if name.startswith("test_") or name.endswith("_test.py"):
                runnable.append(item["path"])
            else:
                other.append(item["path"])
        return ([runnable[i:i + 64]
                 for i in range(0, len(runnable), 64)], other)

    result["selector_chunks"], result["non_runnable_selected"] = \
        _chunks(rendered)
    budget = max(1_000, min(maximum_chars or 20_000, 60_000))
    result["maximum_chars"] = budget
    while len(json.dumps(result, ensure_ascii=False)) + 40 > budget:
        _affected_checkpoint()
        if any(len(item["reasons"]) > 1 for item in rendered):
            for item in rendered:
                item["reasons"] = item["reasons"][:1]
            result["budget_truncated"] = True
            continue
        # Shortened via is [first, "...", last] (len 3); only
        # trim longer ones or this loop never makes progress.
        if any(len(item["reasons"][0]["via"]) > 3 for item in rendered):
            for item in rendered:
                via = item["reasons"][0]["via"]
                if len(via) > 3:
                    item["reasons"][0]["via"] = [via[0], "...", via[-1]]
            result["budget_truncated"] = True
            continue
        if len(rendered) > 1:
            # Pop a batch sized by the measured excess instead of
            # re-serializing the whole result per omitted test
            # (153 selected tests meant ~70 full dumps per call).
            current = len(json.dumps(result, ensure_ascii=False)) + 40
            per_item = max(1, current // max(1, len(rendered)))
            drop = min(len(rendered) - 1,
                       max(1, (current - budget + per_item - 1) // per_item))
            del rendered[len(rendered) - drop:]
            result["omitted_selected"] += drop
            result["truncated"] = True
            result["budget_truncated"] = True
            continue
        break
    result["selector_chunks"], result["non_runnable_selected"] = \
        _chunks(rendered)
    result["returned_chars"] = len(json.dumps(result, ensure_ascii=False))
    return result


def _all_tracked_files(project: ProjectName,
                       resolved_ref: str) -> tuple[set[str], int] | dict:
    """(safe paths, sensitive count) or an error dict."""
    if resolved_ref:
        result = run_git(project, ["ls-tree", "-r", "--name-only", "-z",
                                   resolved_ref], output_limit=4_000_000)
    else:
        # Working tree: tracked + untracked non-ignored, so a new
        # module/test is selectable before its first commit.
        result = run_git(project, ["ls-files", "-co", "--exclude-standard", "-z"],
                         output_limit=4_000_000)
    if not result.get("ok"):
        return result
    if result.get("truncated"):
        return _err("inventory_incomplete", "Tracked-file inventory is incomplete",
                    retryable=True, stage="preflight", truncated=True)
    paths = [p for p in result["output"].split("\x00") if p]
    safe = {p for p in paths if not is_sensitive_path(p)}
    return safe, len(paths) - len(safe)


def _diff_name_status(project: ProjectName, base: str,
                      head: str) -> list[dict[str, Any]] | dict:
    result = run_git(project, ["diff", "--name-status", "-z", "--find-renames",
                               base, head], output_limit=2_000_000)
    if not result.get("ok"):
        return result
    if result.get("truncated"):
        return _err("inventory_incomplete", "Diff inventory is incomplete",
                    retryable=True, stage="preflight", truncated=True)
    fields = [f for f in result["output"].split("\x00") if f]
    changed: list[dict[str, Any]] = []
    index = 0
    while index < len(fields):
        status = fields[index][:1]
        index += 1
        if status in {"R", "C"} and index + 1 < len(fields):
            changed.append({"status": status, "old_path": fields[index],
                            "path": fields[index + 1]})
            index += 2
        elif index < len(fields):
            changed.append({"status": status, "path": fields[index]})
            index += 1
    return changed


def _working_tree_changes(project: ProjectName) -> list[dict[str, Any]] | dict:
    result = run_git(project, ["status", "--porcelain=v1", "-z",
                               "--untracked-files=all"], output_limit=2_000_000)
    if not result.get("ok"):
        return result
    if result.get("truncated"):
        return _err("inventory_incomplete", "Status inventory is incomplete",
                    retryable=True, stage="preflight", truncated=True)
    fields = result["output"].split("\x00")
    changed: list[dict[str, Any]] = []
    index = 0
    while index < len(fields):
        entry = fields[index]
        index += 1
        if len(entry) < 4:
            continue
        code, path = entry[:2], entry[3:]
        if "R" in code or "C" in code:
            old = fields[index] if index < len(fields) else ""
            index += 1
            changed.append({"status": "R", "old_path": old, "path": path})
        elif code == "??":
            changed.append({"status": "A", "path": path})
        elif "D" in code:
            changed.append({"status": "D", "path": path})
        else:
            changed.append({"status": "M", "path": path})
    return changed


def _affected_tests_impl(project: ProjectName, base_ref: str, head_ref: str,
                         changed_paths: list[str],
                         maximum_chars: int) -> dict:
    """Gate + deadline around the heavy selector (see _AFFECTED_GATE)."""
    if not _AFFECTED_GATE.acquire(blocking=False):
        return _err("affected_busy",
                    "Another affected_tests selection is already "
                    "running; retry shortly instead of queueing "
                    "duplicate heavy work",
                    retryable=True, stage="selection",
                    retry_after_seconds=5)
    _AFFECTED_LOCAL.deadline = \
        time.monotonic() + _AFFECTED_DEADLINE_SECONDS
    try:
        return _affected_tests_impl_inner(
            project, base_ref, head_ref, changed_paths, maximum_chars)
    except _AffectedTimeout:
        return _err("affected_timeout",
                    "Affected-test selection exceeded its "
                    f"{_AFFECTED_DEADLINE_SECONDS:.0f}s deadline and "
                    "was stopped; per-file cache progress is kept, "
                    "retry to resume warm",
                    retryable=True, stage="selection",
                    retry_after_seconds=5)
    finally:
        _AFFECTED_LOCAL.deadline = None
        _AFFECTED_GATE.release()


def _affected_tests_impl_inner(project: ProjectName, base_ref: str,
                               head_ref: str,
                         changed_paths: list[str],
                         maximum_chars: int) -> dict:
    if PROJECTS.get(project) is None:
        return _err("unknown_project", "Unknown project")
    modes = sum(bool(x) for x in (base_ref or head_ref, changed_paths))
    if modes > 1 or bool(base_ref) != bool(head_ref):
        return _err("invalid_argument",
                    "Give base_ref+head_ref, changed_paths, or neither "
                    "(working tree vs HEAD)")
    if changed_paths:
        if len(changed_paths) > 200 or any(
                not p or len(p) > 500 or Path(p).is_absolute()
                or ".." in Path(p).parts or "\x00" in p for p in changed_paths):
            return _err("invalid_argument", "Invalid changed_paths")
        built = _get_affected_index(project, "")
        if "error" in built:
            return {"ok": False, **{k: v for k, v in built.items() if k != "index"}}
        inventory = _all_tracked_files(project, "")
        if isinstance(inventory, dict):
            return inventory
        files, _sensitive = inventory
        changed = [{"status": "?", "path": p} for p in changed_paths]
        fingerprint = built["meta"].get("index_fingerprint", "")
        graph_key = (project, fingerprint, fingerprint,
                     hashlib.sha256("\n".join(sorted(files)).encode()).hexdigest())
        result = _affected_tests_in_indexes(
            built["index"], built["index"], changed, files, files,
            maximum_chars,
            index_incomplete=bool(built["meta"]["skipped"]["too_large"]),
            graph_key=graph_key if fingerprint else None)
        result.update({"project": project, "mode": "explicit_paths",
                       "index_complete": not built["index"]["parse_errors"]
                       and not built["meta"]["skipped"]["too_large"]})
        return result
    if base_ref:
        base_ok, base_resolved = resolve_read_ref(project, base_ref)
        head_ok, head_resolved = resolve_read_ref(project, head_ref)
        if not base_ok:
            return _err("invalid_argument", base_resolved)
        if not head_ok:
            return _err("invalid_argument", head_resolved)
        changed = _diff_name_status(project, base_resolved, head_resolved)
        mode = "ref_range"
    else:
        base_ok, base_resolved = resolve_read_ref(project, "HEAD")
        if not base_ok:
            return _err("invalid_argument", base_resolved)
        head_resolved = ""
        changed = _working_tree_changes(project)
        mode = "working_tree"
    if isinstance(changed, dict):
        return changed
    base_built = _get_affected_index(project, base_resolved)
    if "error" in base_built:
        return {"ok": False, **{k: v for k, v in base_built.items() if k != "index"}}
    head_built = _get_affected_index(project, head_resolved)
    if "error" in head_built:
        return {"ok": False, **{k: v for k, v in head_built.items() if k != "index"}}
    base_inventory = _all_tracked_files(project, base_resolved)
    head_inventory = _all_tracked_files(project, head_resolved)
    if isinstance(base_inventory, dict):
        return base_inventory
    if isinstance(head_inventory, dict):
        return head_inventory
    base_files, _ = base_inventory
    head_files, _ = head_inventory
    if mode == "working_tree":
        head_files |= {c["path"] for c in changed if c["status"] == "A"}
        head_files -= {c["path"] for c in changed if c["status"] == "D"}
    incomplete = bool(base_built["meta"]["skipped"]["too_large"]
                      or head_built["meta"]["skipped"]["too_large"])
    base_fp = base_built["meta"].get("index_fingerprint", "")
    head_fp = head_built["meta"].get("index_fingerprint", "")
    graph_key = (project, base_fp, head_fp,
                 hashlib.sha256("\n".join(sorted(base_files | head_files)).encode()).hexdigest())
    result = _affected_tests_in_indexes(
        base_built["index"], head_built["index"], changed,
        base_files, head_files, maximum_chars, index_incomplete=incomplete,
        graph_key=graph_key if base_fp and head_fp else None)
    result.update({
        "project": project, "mode": mode,
        "base_ref": base_resolved, "head_ref": head_resolved or None,
        "index_complete": not incomplete
        and not base_built["index"]["parse_errors"]
        and not head_built["index"]["parse_errors"],
        "parse_errors": (base_built["index"]["parse_errors"]
                         + head_built["index"]["parse_errors"])[:20],
    })
    return result


@mcp.tool()
def affected_tests(project: ProjectName, base_ref: str = "", head_ref: str = "",
                   changed_paths: list[str] | None = None,
                   maximum_chars: int = 20_000) -> dict:
    """Select Python tests affected by a change, read-only, without running
    code. Modes: base_ref+head_ref diff, explicit changed_paths, or neither
    for the working tree vs HEAD (deletes/renames included). Static AST
    import graph over the union of base and head, plus name mapping
    (foo.py <-> test_foo.py), string/path references (mock.patch targets,
    loaded file paths) and conftest subtrees. Uncertainty expands:
    conftest, config/lockfile/workflow, unknown data files, dynamic
    loaders and parse errors widen the selection, and a selection over
    70% of tests becomes all tests. Every selected test carries a reason
    path and confidence; maximum_chars budgets the output. Full CI remains
    the final gate. Android/Go are out of scope."""
    return _affected_tests_impl(project, base_ref, head_ref,
                                changed_paths or [], maximum_chars)

def _affected_shadow_report(selection: dict[str, Any],
                            ci_failed_tests: list[str],
                            ci_outcome: str = "unknown") -> dict[str, Any]:
    """Compare a selection with full-CI failures. Pure; no behavior effect.

    An escape is a test full CI failed that the selector did not pick: the
    one outcome shadow mode exists to catch. Anything that makes the
    comparison unreliable (unknown CI outcome, a failure with no named
    tests, a budget-truncated selection) is inconclusive, never a pass.
    """
    selected = {item["path"] for item in selection.get("selected_tests", [])}
    failed = sorted({p for p in ci_failed_tests if _affected_is_test_path(p)})
    invalid_failed = sorted({p for p in ci_failed_tests
                             if not _affected_is_test_path(p)})
    escapes = [p for p in failed if p not in selected]
    caught = [p for p in failed if p in selected]
    truncated = bool(selection.get("truncated") or selection.get("omitted_selected"))
    if ci_outcome not in {"success", "failure"}:
        verdict = "inconclusive_ci_outcome_unknown"
    elif escapes:
        verdict = "escape_detected"
    elif ci_outcome == "failure" and not failed:
        verdict = "inconclusive_no_failed_tests_reported"
    elif truncated:
        verdict = "inconclusive_selection_truncated"
    else:
        verdict = "no_escape"
    changed = selection.get("changed_paths", [])
    return {
        "ok": True, "shadow": True, "affects_behavior": False,
        "ci_outcome": ci_outcome, "verdict": verdict,
        "total_tests": selection.get("total_tests", 0),
        "selected_count": selection.get("selected_count", len(selected)),
        "all_tests_selected": bool(selection.get("all_tests_selected")),
        "selection_ratio": selection.get("selection_ratio", 0.0),
        "selection_truncated": truncated,
        "ci_failed_tests": failed, "invalid_failed_entries": invalid_failed,
        "caught_failures": caught, "escapes": escapes,
        "escape_count": len(escapes),
        "escape_rate": round(len(escapes) / len(failed), 4) if failed else 0.0,
        "selected_not_failed_count": len(selected - set(failed)),
        "suggested_rules": [{
            "test": escape, "changed_paths": changed,
            "suggestion": "Treat as a selector bug until explained: find the "
                          "missing dependency (dynamic load, fixture, data "
                          "file, plugin) and add a conservative rule or "
                          "explicit mapping, then re-run shadow.",
        } for escape in escapes],
        "criterion": "Trust requires zero unexplained escapes over the "
                     "shadow period; one report cannot prove it. Full CI "
                     "remains the final gate throughout.",
    }


def _affected_shadow_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate shadow reports over a period (escape measurement)."""
    reports = [r for r in records if isinstance(r, dict)]
    failed = sum(len(r.get("ci_failed_tests", [])) if isinstance(
        r.get("ci_failed_tests"), list) else int(r.get("failed_count", 0) or 0)
        for r in reports)
    escapes = sum(int(r.get("escape_count", 0) or 0) for r in reports)
    inconclusive = sum(1 for r in reports
                       if str(r.get("verdict", "")).startswith("inconclusive"))
    ratios = [float(r["selection_ratio"]) for r in reports
              if isinstance(r.get("selection_ratio"), (int, float))]
    return {
        "reports": len(reports), "ci_failed_tests": failed,
        "escape_count": escapes,
        "escape_rate": round(escapes / failed, 4) if failed else 0.0,
        "inconclusive_reports": inconclusive,
        "mean_selection_ratio": round(sum(ratios) / len(ratios), 4) if ratios else 0.0,
        "zero_unexplained_escapes": escapes == 0 and inconclusive == 0
        and len(reports) > 0,
    }


@mcp.tool()
def affected_tests_shadow(project: ProjectName, base_ref: str = "",
                          head_ref: str = "",
                          changed_paths: list[str] | None = None,
                          ci_failed_tests: list[str] | None = None,
                          ci_outcome: Literal["success", "failure",
                                              "unknown"] = "unknown",
                          ci_run_id: int = 0,
                          prior_records: list[dict[str, Any]] | None = None,
                          maximum_chars: int = 20_000) -> dict:
    """Shadow-compare affected_tests against a completed full-CI run.

    Same selection inputs as affected_tests, plus the test files full CI
    failed (ci_failed_tests) and its outcome. Reports escapes (failed but
    not selected), caught failures, selection ratio and a suggested rule
    per escape; prior_records (earlier reports) add a period summary with
    the aggregate escape rate. The comparison is recorded in the audit log
    (counts only). It changes nothing: selection, CI and merge behavior are
    unaffected, and full CI remains the final gate."""
    failed = ci_failed_tests or []
    priors = prior_records or []
    if ci_outcome not in {"success", "failure", "unknown"} \
            or len(failed) > 500 or len(priors) > 200 or ci_run_id < 0 \
            or any(not p or len(p) > 500 or Path(p).is_absolute()
                   or ".." in Path(p).parts or "\x00" in p for p in failed):
        return _err("invalid_argument", "Invalid shadow comparison inputs")
    selection = _affected_tests_impl(project, base_ref, head_ref,
                                     changed_paths or [], 60_000)
    if not selection.get("ok"):
        return selection
    report = _affected_shadow_report(selection, failed, ci_outcome)
    report.update({
        "project": project, "mode": selection.get("mode"),
        "ci_run_id": ci_run_id or None,
        "changed_paths": selection.get("changed_paths", []),
        "expansions": selection.get("expansions", []),
        "selected_tests": [item["path"]
                           for item in selection.get("selected_tests", [])],
    })
    if priors:
        report["period_summary"] = _affected_shadow_summary([*priors, report])
    report["recorded"] = audit(
        "affected_tests_shadow", project, report["escape_count"] == 0,
        f"run={ci_run_id} outcome={ci_outcome} "
        f"selected={report['selected_count']}/{report['total_tests']} "
        f"failed={len(report['ci_failed_tests'])} "
        f"escapes={report['escape_count']} verdict={report['verdict']}")
    budget = max(1_000, min(maximum_chars or 20_000, 60_000))
    report["maximum_chars"] = budget
    report["truncated"] = False
    report["omitted_selected"] = 0
    while len(json.dumps(report, ensure_ascii=False)) + 40 > budget \
            and len(report["selected_tests"]) > 1:
        report["selected_tests"].pop()
        report["omitted_selected"] += 1
        report["truncated"] = True
    report["returned_chars"] = len(json.dumps(report, ensure_ascii=False))
    return report


# --- Phase 2b: sandboxed test jobs (moory:execute only) ----------------------
# The agent sends a profile id and test-file selectors; the operator
# profile, the root-owned broker and the systemd sandbox decide
# everything else.  Disabled unless the operator enabled both the
# policy and the profile (PR-2B4) and granted this identity execute.

TEST_BROKER_SOCKET = os.environ.get(
    "MOORY_TEST_BROKER_SOCKET", "/run/moory-test-broker/broker.sock")


def _broker_client():
    if BrokerClient is None:
        raise RunnerError("execution_unavailable",
                          "test execution modules are missing; update Moory")
    return BrokerClient(TEST_BROKER_SOCKET)


def _job_identity() -> dict[str, str]:
    identity = CURRENT_IDENTITY.get()
    if identity is None:
        return {"agent_id": "local", "auth_method": "local",
                "token_id": "", "client_id": ""}
    return {"agent_id": identity.agent_id,
            "auth_method": identity.auth_method,
            "token_id": identity.token_id,
            "client_id": identity.client_id}


def _tree_fingerprint(project: ProjectName,
                      config: dict[str, Any]) -> tuple[str, list[str]] | dict:
    """Cheap content fingerprint of the working tree, without copying it.

    Tracked clean files contribute their index blob OID; only
    dirty/untracked files are read and hashed.  This is the
    idempotency fingerprint input, so dedupe can happen before
    any snapshot work (2026-12-14: staging first, deduping after,
    made every retry pay the full snapshot and still time out).
    Returns (fingerprint, files) or an error dict.
    """
    listed = run_git(project, ["ls-files", "-s", "-z"],
                     output_limit=4_000_000)
    if not listed["ok"] or listed.get("truncated"):
        return _err("snapshot_failed", "could not list working-tree files",
                    stage="execution")
    status = run_git(project,
                     ["status", "--porcelain=v1", "-z",
                      "--untracked-files=all"],
                     output_limit=4_000_000)
    if not status["ok"] or status.get("truncated"):
        return _err("snapshot_failed", "could not read working-tree status",
                    stage="execution")
    tracked: dict[str, tuple[str, str]] = {}
    for record in listed["output"].split("\x00"):
        if not record or "\t" not in record:
            continue
        meta, path = record.split("\t", 1)
        parts = meta.split()
        if len(parts) == 3:
            tracked[path] = (parts[0], parts[1])
    dirty: set[str] = set()
    deleted: set[str] = set()
    untracked: set[str] = set()
    fields = [field for field in status["output"].split("\x00") if field]
    index = 0
    while index < len(fields):
        record = fields[index]
        index += 1
        if len(record) < 4:
            continue
        code, path = record[:2], record[3:]
        if "R" in code or "C" in code:
            index += 1  # -z rename/copy: next field is the original path
        if code == "??":
            untracked.add(path)
        elif "D" in code:
            deleted.add(path)
        elif code.strip():
            dirty.add(path)
    files = sorted((set(tracked) - deleted) | untracked)
    digest = hashlib.sha256()
    root = config["path"]
    for path in files:
        digest.update(path.encode())
        digest.update(b"\0")
        if path in tracked and path not in dirty and path not in untracked:
            mode, oid = tracked[path]
            digest.update(f"{mode}:{oid}".encode())
        elif is_sensitive_path(path):
            # Snapshot excludes sensitive files; never read them here.
            digest.update(b"<sensitive>")
        else:
            candidate = root / path
            try:
                if candidate.is_symlink() or not candidate.is_file():
                    digest.update(b"<missing>")
                elif candidate.stat().st_size > 32 * 1024 * 1024:
                    return _err("snapshot_too_large",
                                f"snapshot file too large: {path}",
                                stage="execution")
                else:
                    digest.update(hashlib.sha256(
                        candidate.read_bytes()).hexdigest().encode())
            except OSError:
                digest.update(b"<missing>")
        digest.update(b"\0")
    return digest.hexdigest(), files


def _stage_and_attach(project: ProjectName, config_path: Path, job_id: str,
                      staging_id: str, selectors: list[str],
                      profile_id: str) -> None:
    """Background half of run_tests: stage, then broker-attach.

    Runs off the request path so submit returns the job_id at
    once; any failure marks the reserved job as error in the
    broker instead of leaving it staging forever.
    """
    staging_dir = ROOT / "state/test-staging" / staging_id
    try:
        with project_lock(project):
            listing = run_git(
                project, ["ls-files", "-co", "--exclude-standard", "-z"],
                output_limit=4_000_000)
            if not listing["ok"]:
                raise RunnerError("snapshot_failed",
                                  "could not list working-tree files")
            files = [item for item in listing["output"].split("\x00") if item]
            missing = [s for s in selectors if s not in set(files)]
            if missing:
                raise RunnerError(
                    "invalid_selector",
                    f"selector(s) not in the working tree: "
                    f"{', '.join(missing[:5])}")
            snapshot = stage_snapshot(config_path, files, staging_dir)
        _broker_client().request(
            {"action": "attach", "job_id": job_id,
             "staging_id": staging_id}, timeout=180.0)
        audit("run_tests", project, True,
              f"profile={profile_id} job={job_id} attached "
              f"files={snapshot['files']}")
    except Exception as error:  # never leave a job staging forever
        code = getattr(error, "code", type(error).__name__)
        try:
            _broker_client().request(
                {"action": "fail", "job_id": job_id,
                 "error": f"{code}: {error}"[:500]})
        except Exception:
            pass
        audit("run_tests", project, False,
              f"profile={profile_id} job={job_id} staging code={code}")
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)


def _start_staging_thread(project: ProjectName, config_path: Path,
                          job_id: str, staging_id: str,
                          selectors: list[str], profile_id: str) -> None:
    threading.Thread(
        target=_stage_and_attach,
        args=(project, config_path, job_id, staging_id, selectors,
              profile_id),
        daemon=True, name=f"moory-stage-{job_id[:8]}").start()


@mcp.tool()
def run_tests(project: ProjectName, profile_id: str = "python-unit",
              selectors: list[str] | None = None,
              idempotency_key: str = "") -> dict:
    """Queue a sandboxed test job for an operator-enabled profile.

    Requires moory:execute.  ``selectors`` are repository-relative
    Python test files (e.g. tests/test_foo.py, typically from
    affected_tests); empty means the profile default (whole tests/
    tree).  No command, argv, env or resource choice is accepted.
    Execution is offline on a read-only snapshot with the operator's
    CPU/RAM allocation (default 1 core/1024MB; menu option 12),
    5 minutes, one job server-wide.  Returns a job_id at once
    (status "staging" while the snapshot is copied in the
    background, then "queued"); poll test_job_status.  Pass a stable idempotency_key (8-128
    chars) when retrying a submission whose outcome is unknown:
    the same key+parameters returns the original job instead of
    creating a duplicate.  Full CI remains the final gate."""
    if idempotency_key and not re.fullmatch(
            r"[A-Za-z0-9._-]{8,128}", idempotency_key):
        return _err("invalid_argument", "invalid idempotency_key",
                    stage="execution")
    config = PROJECTS.get(project)
    if config is None:
        return _err("unknown_project", "Unknown project")
    profile = (config.get("test_profiles") or {}).get(profile_id)
    if profile is None:
        audit("run_tests", project, False, f"profile={profile_id} unknown")
        return _err("unknown_profile",
                    f"project {project} has no test profile {profile_id}",
                    stage="execution")
    if not profile.get("enabled"):
        audit("run_tests", project, False, f"profile={profile_id} disabled")
        return _err("profile_disabled",
                    f"test profile {profile_id} is disabled; the operator "
                    "must enable test execution first",
                    stage="execution")
    try:
        clean_selectors = _validate_selectors(selectors or [])
    except Exception as error:
        return _err("invalid_selector", str(error)[:300], stage="execution")
    if profile.get("selectors_required") and not clean_selectors:
        return _err(
            "selectors_required",
            f"profile {profile_id} for {project} requires explicit "
            "test selectors (full-suite discover is disabled for it); "
            "use affected_tests selector_chunks",
            stage="execution")
    if stage_snapshot is None:
        return _err("execution_unavailable",
                    "test execution modules are missing; update Moory",
                    stage="execution")
    # Dedupe before heavy work: fingerprint from git OIDs (dirty
    # files hashed), reserve in the broker, return the job_id,
    # and stage/attach in the background.  Staging inside the
    # request exceeded the 30s proxy limit under load, so the
    # caller never learned the job_id and every retry re-staged
    # the whole tree before the broker could deduplicate it.
    tree = _tree_fingerprint(project, config)
    if isinstance(tree, dict):
        return tree
    tree_fingerprint, files = tree
    # Fail fast, before reserving: a selector that is not in the
    # tree would otherwise fail late inside the sandbox.
    missing = [s for s in clean_selectors if s not in set(files)]
    if missing:
        return _err(
            "invalid_selector",
            f"selector(s) not in the working tree: "
            f"{', '.join(missing[:5])}",
            stage="execution")
    fingerprint = hashlib.sha256(json.dumps({
        "project": project, "profile_id": profile_id,
        "selectors": clean_selectors, "tree": tree_fingerprint,
    }, sort_keys=True).encode()).hexdigest()
    staging_id = hashlib.sha256(
        f"{project}:{time.time_ns()}:{os.getpid()}".encode()).hexdigest()[:32]
    try:
        response = _broker_client().request({
            "action": "reserve", "project": project,
            "profile_id": profile_id, "selectors": clean_selectors,
            "staging_id": staging_id, "identity": _job_identity(),
            "idempotency_key": idempotency_key,
            "request_fingerprint": fingerprint if idempotency_key else "",
        })
    except RunnerError as error:
        audit("run_tests", project, False,
              f"profile={profile_id} code={error.code}")
        return _err(error.code, str(error), stage="execution")
    job = response.get("job") or {}
    audit("run_tests", project, True,
          f"profile={profile_id} selectors={len(clean_selectors)} "
          f"job={job.get('job_id', '')} status={job.get('status', '')}"
          f"{' deduplicated' if job.get('deduplicated') else ''}")
    if not job.get("deduplicated") and job.get("job_id"):
        _start_staging_thread(project, config["path"], job["job_id"],
                              staging_id, clean_selectors, profile_id)
    result = format_job(job, detail="summary")
    result["tree_fingerprint"] = tree_fingerprint
    return result

@mcp.tool()
def test_job_status(job_id: str,
                    detail: Literal["summary", "evidence", "full"] = "summary",
                    maximum_chars: int = 20_000) -> dict:
    """Read a sandboxed test job: status, unittest counts, up to three
    root causes, and output at summary/evidence/full detail with a
    character budget.  Requires moory:execute."""
    if not re.fullmatch(r"[a-f0-9]{32}", job_id or ""):
        return _err("invalid_argument", "invalid job_id", stage="execution")
    try:
        response = _broker_client().request(
            {"action": "status", "job_id": job_id})
    except RunnerError as error:
        return _err(error.code, str(error), stage="execution")
    result = format_job(response.get("job") or {}, detail=detail,
                        maximum_chars=maximum_chars)
    if result.get("output"):
        result["output"] = _mask_sensitive_text(result["output"])[0]
    return result


@mcp.tool()
def cancel_test_job(job_id: str) -> dict:
    """Cancel a queued or running sandboxed test job (whole cgroup).
    Requires moory:execute."""
    if not re.fullmatch(r"[a-f0-9]{32}", job_id or ""):
        return _err("invalid_argument", "invalid job_id", stage="execution")
    try:
        response = _broker_client().request(
            {"action": "cancel", "job_id": job_id})
    except RunnerError as error:
        audit("cancel_test_job", "", False, f"job={job_id} code={error.code}")
        return _err(error.code, str(error), stage="execution")
    job = response.get("job") or {}
    audit("cancel_test_job", str(job.get("project", "")), True,
          f"job={job_id} status={job.get('status', '')}")
    return format_job(job, detail="summary")



# --- Phase 1b: diff review + patched-syntax check + CI root causes -----------
# Pure helpers first (text in, dict out): unit-testable without PROJECTS/git.
# Reuses existing SECRET_PATTERN, is_sensitive_path, _mask_sensitive_text.

REVIEW_MAX_FILES = 100
REVIEW_MAX_FINDINGS = 100
REVIEW_LARGE_FILE_LINES = 500
REVIEW_LARGE_DIFF_LINES = 2_000
REVIEW_LONG_LINE_CHARS = 2_000
CI_SUMMARY_BUDGET_CHARS = 3_000
CI_MAX_CAUSES = 3

_LOCKFILES = {
    "requirements.lock", "uv.lock", "poetry.lock", "pipfile.lock",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock",
    "go.sum", "gemfile.lock", "composer.lock", "gradle.lockfile",
    "flake.lock", "pubspec.lock",
}
_CONFIG_NAMES = {
    "pyproject.toml", "setup.cfg", "tox.ini", "pytest.ini", ".coveragerc",
    "build.gradle", "build.gradle.kts", "settings.gradle",
    "settings.gradle.kts", "gradle.properties", "libs.versions.toml",
    "dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "package.json", "cargo.toml", "go.mod", ".gitattributes",
    ".gitignore", "gradle-wrapper.properties",
}
_CODE_SUFFIXES = {".py", ".kt", ".kts", ".java", ".js", ".jsx", ".ts",
                  ".tsx", ".go", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp"}
_TEST_CASE_RE = re.compile(
    r"^\s*(?:async\s+)?def\s+test\w*\s*\(|^\s*@Test\b"
    r"|^\s*(?:public\s+)?void\s+test\w*\s*\(|^\s*fun\s+test\w*\s*\("
    r"|^\s*(?:it|test)\s*\(")
_TODO_RE = re.compile(r"\b(TODO|FIXME|XXX|HACK)\b")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _git_unquote(value: str) -> str:
    """Decode git C-style quoted path ("...\\303\\251...") if present."""
    value = value.strip()
    if len(value) < 2 or not (value.startswith('"') and value.endswith('"')):
        return value
    raw = bytearray()
    body, i = value[1:-1], 0
    escapes = {"n": 10, "t": 9, '"': 34, "\\": 92}
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if nxt in "01234567":
                raw.append(int(body[i + 1:i + 4], 8)); i += 4; continue
            raw.append(escapes.get(nxt, ord(nxt))); i += 2; continue
        raw.extend(body[i].encode("utf-8")); i += 1
    return raw.decode("utf-8", errors="replace")


def _patch_side_path(value: str) -> str | None:
    value = _git_unquote(value.split("\t")[0])
    if value in {"/dev/null", ""}:
        return None
    return value[2:] if value.startswith(("a/", "b/")) else value


def _parse_unified_diff(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse unified diff into per-file stats + added/removed lines.

    Internal keys (_added/_removed: [(new_or_old_lineno, text)]) are stripped
    by _review_diff_text before returning. Hunk line counts are verified;
    a mismatch is reported, never silently treated as a clean review.
    """
    files: list[dict[str, Any]] = []
    errors: list[str] = []
    cur: dict[str, Any] | None = None
    old_no = new_no = old_left = new_left = 0
    in_binary = False

    def finish() -> None:
        if cur is not None and (old_left or new_left):
            errors.append(f"hunk count mismatch in {cur.get('path') or '?'}")

    for line in text.splitlines():
        if line.startswith("diff --git "):
            finish()
            cur = {"path": None, "old_path": None, "status": "modified",
                   "additions": 0, "deletions": 0, "binary": False,
                   "old_mode": None, "new_mode": None,
                   "_added": [], "_removed": []}
            files.append(cur)
            old_left = new_left = 0
            in_binary = False
            try:
                fields = shlex.split(line)
                if len(fields) >= 4:
                    cur["old_path"] = _patch_side_path(fields[2])
                    cur["path"] = _patch_side_path(fields[3])
            except ValueError:
                errors.append("unparseable diff --git header")
            continue
        if cur is None:
            continue  # preamble (commit message etc.) is not reviewed
        if in_binary:
            continue  # base85 payload until next diff --git
        if line.startswith("GIT binary " + "patch") or line.startswith("Binary files "):
            cur["binary"] = True
            in_binary = line.startswith("GIT binary " + "patch")
            continue
        if old_left == 0 and new_left == 0:  # header zone
            for prefix, key in (("--- ", "old_path"), ("+++ ", "path"),
                                ("rename " + "from ", "old_path"),
                                ("rename to ", "path"),
                                ("copy " + "from ", "old_path"), ("copy to ", "path")):
                if line.startswith(prefix):
                    cur[key] = _patch_side_path(line[len(prefix):])
                    if prefix.startswith(("rename", "copy")):
                        cur["status"] = "renamed"
                    break
            else:
                for prefix, key in (("new file mode ", "new_mode"),
                                    ("deleted file mode ", "old_mode"),
                                    ("old mode ", "old_mode"),
                                    ("new mode ", "new_mode")):
                    if line.startswith(prefix):
                        cur[key] = line[len(prefix):].strip()
                        break
                if line.startswith("new file mode "):
                    cur["status"] = "added"
                elif line.startswith("deleted file mode "):
                    cur["status"] = "deleted"
            m = _HUNK_RE.match(line)
            if m:
                old_no, new_no = int(m.group(1)), int(m.group(3))
                old_left = int(m.group(2) or 1)
                new_left = int(m.group(4) or 1)
            continue
        # hunk body
        if line.startswith("\\"):  # "\ No newline at end of file"
            continue
        tag, body = line[:1], line[1:]
        if tag == "+":
            cur["additions"] += 1
            cur["_added"].append((new_no, body)); new_no += 1; new_left -= 1
        elif tag == "-":
            cur["deletions"] += 1
            cur["_removed"].append((old_no, body)); old_no += 1; old_left -= 1
        elif tag in {" ", ""}:
            old_no += 1; new_no += 1; old_left -= 1; new_left -= 1
        else:
            errors.append(f"unexpected hunk line in {cur.get('path') or '?'}")
            old_left = new_left = 0
        if old_left < 0 or new_left < 0:
            errors.append(f"hunk overrun in {cur.get('path') or '?'}")
            old_left = new_left = 0
    finish()
    for entry in files:
        if entry["status"] == "modified":
            if entry["old_path"] is None and entry["path"]:
                entry["status"] = "added"
            elif entry["path"] is None and entry["old_path"]:
                entry["status"] = "deleted"
                entry["path"] = entry["old_path"]
        entry["path"] = entry["path"] or entry["old_path"] or ""
        if entry["old_path"] == entry["path"]:
            entry["old_path"] = None
    return files, errors


def _is_test_path(path: str) -> bool:
    parts = path.lower().split("/")
    name = parts[-1] if parts else ""
    return (any(p in {"tests", "test", "androidtest", "__tests__"}
                for p in parts[:-1])
            or name.startswith("test_") or name.endswith(
                ("_test.py", "_test.go", ".test.ts", ".test.js",
                 "test.kt", "test.java", "tests.kt", "tests.java")))


def _review_diff_text(text: str, *, source: str,
                      truncated: bool = False) -> dict[str, Any]:
    """Deterministic block/warn review of one unified diff. No LLM, no score.

    block: sensitive path, secret in an *added* line, unsafe path, symlink.
    warn:  everything else. Finding messages never echo a matched secret.
    """
    files, parse_errors = _parse_unified_diff(text)
    findings: list[dict[str, Any]] = []

    def add(level: str, code: str, path: str = "", line: int | None = None,
            **detail: Any) -> None:
        item: dict[str, Any] = {"level": level, "code": code}
        if path:
            item["path"] = path
        if line is not None:
            item["line"] = line
        if detail:
            item["detail"] = detail
        findings.append(item)

    code_changed: list[str] = []
    test_changed = False
    total_add = total_del = 0
    for entry in files:
        path, old = entry["path"], entry["old_path"]
        total_add += entry["additions"]; total_del += entry["deletions"]
        for candidate in {path, old} - {None, ""}:
            if (Path(candidate).is_absolute() or ".." in Path(candidate).parts
                    or ".git" in Path(candidate).parts or "\x00" in candidate):
                add("block", "unsafe_path", candidate)
            elif is_sensitive_path(candidate):
                add("block", "sensitive_path", candidate)
        if entry["new_mode"] == "120000":
            add("block", "symlink_added", path)
        elif entry["new_mode"] == "100755" and entry["old_mode"] != "100755":
            add("warn", "executable_added", path)
        name = path.lower().rsplit("/", 1)[-1]
        if re.match(r"\.github/(workflows|actions)/", path):
            add("warn", "workflow_change", path)
        if name in _LOCKFILES:
            add("warn", "lockfile_change", path)
        elif name in _CONFIG_NAMES or path.endswith(
                (".gradle", ".gradle.kts")):
            add("warn", "config_change", path)
        if entry["binary"]:
            add("warn", "binary_change", path, status=entry["status"])
        changed = entry["additions"] + entry["deletions"]
        if changed > REVIEW_LARGE_FILE_LINES:
            add("warn", "large_file_change", path,
                additions=entry["additions"], deletions=entry["deletions"])
        is_test = _is_test_path(path)
        if is_test and entry["status"] != "deleted":
            test_changed = True
        if is_test and entry["status"] == "deleted":
            add("warn", "test_file_deleted", path,
                deletions=entry["deletions"])
        elif is_test:
            removed_cases = sum(1 for _, t in entry["_removed"]
                                if _TEST_CASE_RE.match(t))
            added_cases = sum(1 for _, t in entry["_added"]
                              if _TEST_CASE_RE.match(t))
            if removed_cases > added_cases:
                add("warn", "test_cases_removed", path,
                    removed=removed_cases, added=added_cases)
            elif (entry["deletions"] - entry["additions"] >= 20
                    and entry["deletions"] > 2 * max(1, entry["additions"])):
                add("warn", "test_file_shrunk", path,
                    additions=entry["additions"],
                    deletions=entry["deletions"])
        if (not is_test and Path(path).suffix.lower() in _CODE_SUFFIXES
                and entry["status"] != "deleted"
                and name not in {"__init__.py", "conftest.py"}):
            code_changed.append(path)
        todo_lines: list[int] = []
        secret_found = False
        for lineno, added in entry["_added"]:
            if _contains_secret(added):
                secret_found = True
                add("block", "secret_in_added_line", path, lineno)
            if _TODO_RE.search(added):
                todo_lines.append(lineno)
            if len(added) > REVIEW_LONG_LINE_CHARS:
                add("warn", "very_long_added_line", path, lineno,
                    chars=len(added))
        if not secret_found and len(entry["_added"]) > 1:
            joined_added = "\n".join(
                text for _ln, text in entry["_added"])
            if _contains_secret(joined_added):
                add("block", "secret_in_added_line", path,
                    entry["_added"][0][0])
        if todo_lines:
            add("warn", "new_todo_fixme", path, todo_lines[0],
                count=len(todo_lines), lines=todo_lines[:10])
    if code_changed and not test_changed:
        add("warn", "code_without_test_change",
            detail={"paths": code_changed[:10], "count": len(code_changed)})
    if total_add + total_del > REVIEW_LARGE_DIFF_LINES:
        add("warn", "large_diff", detail={"additions": total_add,
                                          "deletions": total_del})
    for error in parse_errors[:5]:
        add("warn", "diff_parse_incomplete", detail={"error": error})
    if truncated:
        add("warn", "diff_truncated",
            detail={"note": "review is incomplete; narrow the diff"})
    blocked = any(f["level"] == "block" for f in findings)
    incomplete = truncated or bool(parse_errors)
    verdict = ("block" if blocked else "incomplete" if incomplete
               else "warn" if findings else "clean")
    public_files = [{k: v for k, v in e.items() if not k.startswith("_")}
                    for e in files[:REVIEW_MAX_FILES]]
    return {
        "ok": verdict in {"clean", "warn"},
        "verdict": verdict, "blocked": blocked, "incomplete": incomplete,
        "source": source,
        "files": public_files, "total_files": len(files),
        "files_omitted": max(0, len(files) - REVIEW_MAX_FILES),
        "additions": total_add, "deletions": total_del,
        "findings": findings[:REVIEW_MAX_FINDINGS],
        "total_findings": len(findings),
        "findings_omitted": max(0, len(findings) - REVIEW_MAX_FINDINGS),
        "note": "Deterministic rules only; warn != unsafe, clean != correct.",
    }


def _validate_patched_syntax(root: Path, patch_text: str, paths: list[str],
                             tmp_parent: Path) -> dict[str, Any]:
    """Syntax-check the *post-image* of a patch without touching the repo.

    Copies only the affected pre-image files into a fresh temp dir, runs
    `git apply` there (data transformation only; no hooks, no filters, no
    repo code is executed, no token in env), then ast/json/tomllib-parses
    the resulting .py/.json/.toml exactly like validate_project.
    Caller must already hold the write lock and have validated paths
    (no absolute/.. /.git/sensitive/symlink components).
    """
    checked = {"python": 0, "json": 0, "toml": 0}
    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    if len(paths) > 100:
        return {"ok": False, "checked": checked, "skipped": skipped,
                "findings": [{"path": "", "error": "too many paths"}],
                "execution_policy": "Patched files were parsed, not executed."}
    patch_file: Path | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="dvcheck-",
                                         dir=str(tmp_parent)) as tmp:
            work = Path(tmp)
            total = 0
            for relative in paths:
                source = root / relative
                if not source.exists() and not source.is_symlink():
                    continue  # new file: git apply creates it in temp
                if source.is_symlink() or not source.is_file():
                    skipped.append({"path": relative, "reason": "not_regular"})
                    continue
                size = source.stat().st_size
                total += size
                if size > 1_000_000 or total > 10_000_000:
                    skipped.append({"path": relative, "reason": "too_large"})
                    continue
                dest = work / relative
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(source.read_bytes())  # bytes only, no mode
            fd, name = tempfile.mkstemp(prefix="dvpatch-", suffix=".diff",
                                        dir=str(tmp_parent))
            patch_file = Path(name)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(patch_text)
            os.chmod(patch_file, 0o600)
            env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:"
                           "/usr/bin:/sbin:/bin",
                   "HOME": str(work), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                   "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                   "GIT_CONFIG_SYSTEM": "/dev/null",
                   "GIT_TERMINAL_PROMPT": "0"}
            try:
                applied = subprocess.run(
                    ["git", "-c", "core.hooksPath=/dev/null",
                     "-c", "core.attributesFile=/dev/null",
                     "apply", "--whitespace=error-all", str(patch_file)],
                    cwd=str(work), env=env, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, timeout=15, check=False, shell=False)
            except subprocess.TimeoutExpired:
                return {"ok": False, "checked": checked, "skipped": skipped,
                        "findings": [{"path": "",
                                      "error": "temp git apply timed out"}],
                        "execution_policy":
                            "Patched files were parsed, not executed."}
            if applied.returncode != 0:
                return {"ok": False, "checked": checked, "skipped": skipped,
                        "findings": [{"path": "", "error":
                                      "temp git apply failed: "
                                      + applied.stderr[-500:]}],
                        "execution_policy":
                            "Patched files were parsed, not executed."}
            for relative in paths:
                suffix = Path(relative).suffix.lower()
                if suffix not in {".py", ".json", ".toml"}:
                    skipped.append({"path": relative,
                                    "reason": "unsupported_suffix"})
                    continue
                dest = work / relative
                if dest.is_symlink() or not dest.is_file():
                    skipped.append({"path": relative,
                                    "reason": "deleted_or_symlink"})
                    continue
                if dest.stat().st_size > 1_000_000:
                    skipped.append({"path": relative, "reason": "too_large"})
                    continue
                try:
                    text = dest.read_text(encoding="utf-8")
                    if suffix == ".py":
                        ast.parse(text, filename=relative); checked["python"] += 1
                    elif suffix == ".json":
                        json.loads(text); checked["json"] += 1
                    else:
                        tomllib.loads(text); checked["toml"] += 1
                except (OSError, UnicodeError, SyntaxError, ValueError) as e:
                    findings.append({"path": relative,
                                     "line": getattr(e, "lineno", None),
                                     "error": str(e)[:500]})
    finally:
        if patch_file is not None:
            patch_file.unlink(missing_ok=True)
    incomplete = any(s["reason"] in {"too_large", "not_regular"}
                     for s in skipped)
    return {"ok": not findings and not incomplete, "checked": checked,
            "findings": findings, "skipped": skipped,
            "complete": not incomplete,
            "execution_policy": "Patched files were parsed, not executed."}

@mcp.tool()
def review_diff(project: ProjectName, patch_text: str = "", staged: bool = False) -> dict:
    """Deterministic block/warn review of a patch or the staged/working diff; read-only."""
    if patch_text:
        if len(patch_text.encode("utf-8", "ignore")) > MAX_PATCH_BYTES:
            return _err("invalid_argument", "Patch must be at most 500000 bytes", stage="preflight")
        return _review_diff_text(patch_text, source="patch")
    if project not in PROJECTS:
        return _err("unknown_project", "Unknown project")
    args = ["diff", "--no-ext-diff", "--no-textconv", "-U0"]
    if staged:
        args.append("--cached")
    result = run_git(project, args, output_limit=2_000_000)
    if not result.get("ok"):
        return result
    review = _review_diff_text(result.get("output", ""),
                               source="staged" if staged else "working",
                               truncated=bool(result.get("output_truncated")))
    if not staged:
        status = run_git(project, ["status", "--porcelain=v1", "-z", "--untracked-files=all"],
                         output_limit=1_000_000)
        review["untracked_not_reviewed"] = sum(
            1 for entry in status.get("output", "").split("\x00") if entry.startswith("?? "))
    return review



@mcp.tool()
def validate_changes(project: ProjectName, staged: bool = False) -> dict:
    """Run Git whitespace validation without modifying files."""
    arguments = ["diff"]
    if staged:
        arguments.append("--cached")
    arguments.append("--check")
    return run_git(project, arguments)


_VALIDATE_CACHE: OrderedDict[tuple[str, str], dict | None] = OrderedDict()
_VALIDATE_CACHE_LOCK = threading.Lock()
_VALIDATE_CACHE_MAX = 4096


def _validate_content(suffix: str, data: bytes) -> tuple[dict | None, bool]:
    """Parse one file's bytes, cached by content hash. Returns (finding, cache_hit)."""
    key = (suffix, hashlib.sha256(data).hexdigest())
    with _VALIDATE_CACHE_LOCK:
        if key in _VALIDATE_CACHE:
            _VALIDATE_CACHE.move_to_end(key)
            cached = _VALIDATE_CACHE[key]
            return (dict(cached) if cached else None), True
    finding = None
    try:
        text = data.decode("utf-8")
        if suffix == ".py":
            ast.parse(text)
        elif suffix == ".json":
            json.loads(text)
        else:
            tomllib.loads(text)
    except (UnicodeError, SyntaxError, ValueError) as error:
        message = str(error)
        # SyntaxError text may embed a filename; keep only the message part.
        finding = {"line": getattr(error, "lineno", None),
                   "error": (getattr(error, "msg", None) or message)[:500]}
    with _VALIDATE_CACHE_LOCK:
        _VALIDATE_CACHE[key] = dict(finding) if finding else None
        while len(_VALIDATE_CACHE) > _VALIDATE_CACHE_MAX:
            _VALIDATE_CACHE.popitem(last=False)
    return finding, False


@mcp.tool()
def validate_project(project: ProjectName, extra_paths: list[str] = [],
                     scope: Literal["all", "changed"] = "all") -> dict:
    """Bounded static validation without executing repository code.

    scope=all checks every tracked file (parse results cached by content
    hash, so repeats are near-free); scope=changed checks only changed
    plus extra_paths. Findings, cache hits/misses and completeness are
    reported exactly.
    """
    config = PROJECTS.get(project)
    if config is None:
        return _err("unknown_project", "Unknown project")
    if scope not in {"all", "changed"}:
        return _err("invalid_argument", "scope must be all or changed")
    if scope == "changed":
        paths = list(dict.fromkeys(changed_paths(project) + extra_paths))
        whitespace = run_git(project, ["diff", "--check", "--", *paths]) if paths else {"ok": True}
        incomplete = False
    else:
        whitespace = validate_changes(project, staged=False)
        collected: list[str] = []
        total_listed = 0

        def sink(line: str, _chars: int, _truncated: bool) -> None:
            nonlocal total_listed
            total_listed += 1
            if len(collected) < 2000:
                collected.append(line)

        listed = run_git(project, ["ls-files"], output_limit=0, line_sink=sink)
        if not listed.get("ok"):
            return listed
        paths = list(dict.fromkeys(collected + extra_paths))
        incomplete = total_listed > 2000
    root = config["path"].resolve()
    findings: list[dict[str, Any]] = []
    checked = {"python": 0, "json": 0, "toml": 0}
    skipped_large_paths: list[str] = []
    hits = misses = 0
    for relative in paths[:2000]:
        suffix = Path(relative).suffix.lower()
        if suffix not in {".py", ".json", ".toml"} or is_sensitive_path(relative):
            continue
        candidate = (root / relative).resolve()
        if root not in candidate.parents or not candidate.is_file() or candidate.is_symlink():
            continue
        if candidate.stat().st_size > 1_000_000:
            skipped_large_paths.append(relative)
            continue
        try:
            data = candidate.read_bytes()
        except OSError as error:
            findings.append({"path": relative, "line": None, "error": str(error)[:500]})
            continue
        finding, hit = _validate_content(suffix, data)
        hits += int(hit)
        misses += int(not hit)
        if finding:
            findings.append({"path": relative, **finding})
            if len(findings) >= 50:
                break
        else:
            checked[{"py": "python", "json": "json", "toml": "toml"}[suffix[1:]]] += 1
    return {
        "ok": bool(whitespace.get("ok")) and not findings and not incomplete and not skipped_large_paths,
        "scope": scope,
        "checks": {"whitespace": bool(whitespace.get("ok")), "syntax": checked},
        "findings": findings,
        "skipped_large_files": len(skipped_large_paths),
        "skipped_large_paths": skipped_large_paths[:50],
        "cache": {"hits": hits, "misses": misses, "entries": len(_VALIDATE_CACHE)},
        "truncated": len(findings) >= 50 or incomplete,
        "complete": not incomplete and not skipped_large_paths and len(findings) < 50,
        "execution_policy": "Repository code was parsed but not executed.",
    }

@mcp.tool()
def sync_project(project: ProjectName) -> dict:
    """Fetch and fast-forward only the approved branch. Modifies the local clone."""
    with project_lock(project):
        allowed, reason = guard_project(project, require_clean=True)
        if not allowed:
            audit("sync", project, False, reason)
            return _err("blocked_branch" if reason.startswith("Blocked branch") else "dirty_worktree" if reason == "Working tree must be clean" else "preflight_failed", reason, stage="preflight")

        if not audit("sync_preflight", project, True, "write preflight"):
            return _err("audit_unavailable", "Audit log unavailable; sync blocked", retryable=True, stage="audit")
        ok_branch, branch = current_branch(project)
        if not ok_branch:
            return _err("preflight_failed", branch, stage="preflight")
        fetch = run_git(project, ["fetch", "origin", branch], timeout=90, network=True)
        if not fetch["ok"]:
            audit("sync", project, False, fetch["error"])
            return fetch

        merge = run_git(project, ["merge", "--ff-only", f"origin/{branch}"])
        audit("sync", project, merge["ok"], merge["error"])
        return merge


@mcp.tool()
def checkout_branch(project: ProjectName, branch: str, confirmation: str = "") -> dict:
    """Switch the local clone to a writable branch. Requires a clean working tree."""
    with project_lock(project):
        if project not in PROJECTS:
            return _err("unknown_project", "Unknown project")
        if confirmation.strip() != f"CHECKOUT {project} {branch}":
            return _err("confirmation_mismatch", f"Confirmation must be 'CHECKOUT {project} {branch}'", stage="preflight")
        if not branch_write_allowed(project, branch):
            return _err("blocked_branch", f"Branch is not writable; allowed: {', '.join(writable_branches(project))}", stage="preflight")
        status = run_git(project, ["status", "--porcelain"])
        if not status["ok"]:
            return status
        if status["output"].strip():
            return _err("dirty_worktree", "Working tree must be clean", stage="preflight")
        if not audit("checkout_preflight", project, True, branch):
            return _err("audit_unavailable", "Audit log unavailable; checkout blocked", retryable=True, stage="audit")
        switched = run_git(project, ["checkout", branch])
        audit("checkout", project, switched["ok"], switched["error"] or branch)
        return switched


@mcp.tool()
def create_branch(project: ProjectName, branch: str, start_ref: str = "", confirmation: str = "") -> dict:
    """Create a writable branch from any ref and switch to it. Requires a clean working tree."""
    with project_lock(project):
        if project not in PROJECTS:
            return _err("unknown_project", "Unknown project")
        if confirmation.strip() != f"CREATE BRANCH {project} {branch}":
            return _err("confirmation_mismatch", f"Confirmation must be 'CREATE BRANCH {project} {branch}'", stage="preflight")
        if not READ_REF_PATTERN.match(branch) or ".." in branch or branch.startswith("-"):
            return {"ok": False, "error": "Branch must be a simple name"}
        if not branch_write_allowed(project, branch):
            return _err("blocked_branch", f"Branch is not writable; allowed: {', '.join(writable_branches(project))}", stage="preflight")
        existing = run_git(project, ["rev-parse", "--verify", "--quiet", f"refs/heads/{branch}"])
        if existing["output"].strip():
            return _err("duplicate", "Branch already exists; use checkout_branch", stage="preflight")
        ref_ok, resolved_ref = resolve_read_ref(project, start_ref)
        if not ref_ok:
            return _err("invalid_argument", resolved_ref)
        status = run_git(project, ["status", "--porcelain"])
        if not status["ok"]:
            return status
        if status["output"].strip():
            return _err("dirty_worktree", "Working tree must be clean", stage="preflight")
        if not audit("create_branch_preflight", project, True, branch):
            return _err("audit_unavailable", "Audit log unavailable; branch creation blocked", retryable=True, stage="audit")
        arguments = ["checkout", "-b", branch]
        if resolved_ref:
            arguments.append(resolved_ref)
        created = run_git(project, arguments)
        audit("create_branch", project, created["ok"], created["error"] or branch)
        return created


@mcp.tool()
def delete_branch(project: ProjectName, branch: str, remote: bool = False, confirmation: str = "") -> dict:
    """Delete a writable branch locally and optionally on GitHub. Requires an agent-supplied operation marker for an authorized request."""
    with project_lock(project):
        config = PROJECTS.get(project)
        if config is None:
            return _err("unknown_project", "Unknown project")
        if confirmation.strip() != f"DELETE BRANCH {project} {branch}":
            return _err("confirmation_mismatch", f"Confirmation must be 'DELETE BRANCH {project} {branch}'", stage="preflight")
        if not READ_REF_PATTERN.match(branch) or ".." in branch or branch.startswith("-"):
            return {"ok": False, "error": "Branch must be a simple name"}
        if branch == str(config["branch"]):
            return _err("blocked_branch", "The registered default branch cannot be deleted", stage="preflight")
        if not branch_write_allowed(project, branch):
            return _err("blocked_branch", f"Branch is not writable; allowed: {', '.join(writable_branches(project))}", stage="preflight")
        ok_branch, active = current_branch(project)
        if not ok_branch:
            return {"ok": False, "error": active}
        if active == branch:
            return _err("preflight_failed", "Check out another branch before deleting this one", stage="preflight")
        if not audit("delete_branch_preflight", project, True, branch):
            return _err("audit_unavailable", "Audit log unavailable; branch deletion blocked", retryable=True, stage="audit")
        local = run_git(project, ["branch", "--delete", "--force", branch])
        remote_result: dict[str, Any] | None = None
        if remote:
            remote_result = run_git(project, ["push", "origin", "--delete", branch], timeout=90, network=True)
        succeeded = local["ok"] and (remote_result is None or remote_result["ok"])
        audit("delete_branch", project, succeeded, branch)
        return {"ok": succeeded, "branch": branch, "local": local, "remote": remote_result}


def _discard_status_entries(project: ProjectName) -> tuple[list[dict[str, Any]] | None, dict | None]:
    """Parse porcelain v1 -z status (untracked expanded, ignored omitted)."""
    result = run_git(project, ["status", "--porcelain=v1", "-z", "--untracked-files=all"],
                     output_limit=2_000_000)
    if not result["ok"]:
        return None, result
    if result.get("output_truncated"):
        return None, _err("status_too_large", "Too many changed paths to preview safely; "
                          "narrow the working tree first", stage="preflight")
    fields = result["output"].split("\x00")
    entries: list[dict[str, Any]] = []
    index = 0
    while index < len(fields):
        field = fields[index]
        index += 1
        if len(field) < 4:
            continue
        status, path = field[:2], field[3:]
        entry: dict[str, Any] = {
            "path": path,
            "status": status,
            "kind": "untracked" if status == "??" else "tracked",
            "staged": status[0] not in " ?!",
            "unstaged": status[1] not in " ?!",
            "sensitive": is_sensitive_path(path),
        }
        if ("R" in status or "C" in status) and index < len(fields):
            entry["rename_from"] = fields[index]
            index += 1
        entries.append(entry)
    return entries, None


def _valid_discard_path(path: Any) -> bool:
    return (isinstance(path, str) and 1 <= len(path) <= 1000
            and not any(char in path for char in "\x00\n\r")
            and not Path(path).is_absolute() and not path.endswith("/")
            and all(part not in ("", ".", "..", ".git") for part in path.split("/")))


def _worktree_fingerprint(root: Path, path: str) -> str:
    """Content identity of one worktree path without following symlinks."""
    target = root / path
    try:
        info = target.lstat()
    except OSError:
        return "missing"
    if target.is_symlink():
        return "symlink:" + os.readlink(target)
    if not target.is_file():
        return f"other:{info.st_mode:o}"
    digest = hashlib.sha256()
    try:
        with target.open("rb") as handle:
            for chunk in iter(lambda: handle.read(262_144), b""):
                digest.update(chunk)
    except OSError:
        return "unreadable"
    return f"file:{info.st_mode & 0o777:o}:{digest.hexdigest()}"


@mcp.tool()
def discard_local_changes(
    project: ProjectName,
    paths: list[str] = [],
    include_untracked: bool = False,
    check_only: bool = True,
    confirmation: str = "",
) -> dict:
    """Preview (check_only=true, default) or discard local working-tree changes.

    Tracked staged/unstaged changes are restored from HEAD (index and
    worktree); branches and commits are never touched and this is not a
    reset. Untracked files are kept unless include_untracked=true, and
    sensitive untracked files are never deleted. Ignored files are never
    touched. paths=[] selects every tracked change (plus untracked when
    requested); explicit paths select exactly those changed paths, with
    staged renames expanding to both sides. Preview returns the exact
    change list and required_confirmation, which binds project, branch,
    HEAD and the content fingerprint of the previewed selection: if
    anything changed since the preview, execution refuses and returns a
    fresh preview instead of discarding unseen work. Requires a writable
    branch and moory:write scope; execution is audit-logged with identity.
    """
    config = PROJECTS.get(project)
    if config is None:
        return _err("unknown_project", "Unknown project")
    requested = list(dict.fromkeys(paths))
    if len(requested) > 500 or any(not _valid_discard_path(path) for path in requested):
        return _err("invalid_argument", "Discard paths must be relative paths inside the project",
                    stage="preflight")
    root = config["path"].resolve()

    with project_lock(project):
        entries, failure = _discard_status_entries(project)
        if entries is None:
            return failure or _err("preflight_failed", "Could not read status", stage="preflight")
        ok_branch, branch = current_branch(project)
        if not ok_branch:
            branch = ""
        head_result = run_git(project, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
        head = head_result["output"].strip() if head_result["ok"] else ""
        git_dir_result = run_git(project, ["rev-parse", "--git-dir"])
        git_dir = Path(git_dir_result["output"].strip()) if git_dir_result["ok"] else Path(".git")
        if not git_dir.is_absolute():
            git_dir = root / git_dir
        operation_in_progress = any((git_dir / name).exists() for name in
                                    ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD",
                                     "rebase-merge", "rebase-apply"))

        untracked = [entry for entry in entries if entry["kind"] == "untracked"]
        tracked = [entry for entry in entries if entry["kind"] == "tracked"]
        if requested:
            selected: list[dict[str, Any]] = []
            unchanged: list[str] = []
            needs_untracked_flag: list[str] = []
            for path in requested:
                matches = [entry for entry in entries
                           if entry["path"] == path
                           or ("R" in entry["status"] and entry.get("rename_from") == path)]
                if not matches:
                    unchanged.append(path)
                    continue
                for entry in matches:
                    if entry["kind"] == "untracked" and not include_untracked:
                        if not any(item["path"] == path and item["kind"] == "tracked"
                                   for item in matches):
                            needs_untracked_flag.append(path)
                        continue
                    if entry not in selected:
                        selected.append(entry)
            if unchanged:
                return _err("invalid_argument", "Discard paths must currently be changed",
                            stage="preflight", unchanged_paths=unchanged)
            if needs_untracked_flag:
                return _err("invalid_argument",
                            "Untracked paths need include_untracked=true to be discarded",
                            stage="preflight", untracked_paths=needs_untracked_flag)
        else:
            selected = list(tracked) + (list(untracked) if include_untracked else [])
        if len(selected) > 1000:
            return _err("invalid_argument", "Too many changed paths selected (max 1000); "
                        "discard an explicit paths subset instead", stage="preflight",
                        selected_count=len(selected))

        selected_untracked = [entry for entry in selected if entry["kind"] == "untracked"]
        restore_paths: list[str] = []
        for entry in selected:
            if entry["kind"] != "tracked":
                continue
            for candidate in (entry["path"], entry.get("rename_from", "")):
                # A staged rename discards both sides; a copy source is not
                # part of the change and must keep its own modifications.
                if candidate and (candidate == entry["path"] or "R" in entry["status"]):
                    if candidate not in restore_paths:
                        restore_paths.append(candidate)
        selected_untracked_paths = {entry["path"] for entry in selected_untracked}
        present_untracked_paths = {entry["path"] for entry in untracked}

        # Gitlinks (submodules) cannot be restored to a clean state by
        # restoring paths, so they are blocked rather than half-discarded.
        gitlink_paths: set[str] = set()
        if restore_paths:
            for arguments in (["ls-files", "-s", "-z", "--"],
                              ["ls-tree", "-z", "HEAD", "--"] if head else None):
                if arguments is None:
                    continue
                listing = run_git(project, ["--literal-pathspecs", *arguments, *restore_paths],
                                  output_limit=1_000_000)
                if listing["ok"]:
                    for field in listing["output"].split("\x00"):
                        meta, _, listed = field.partition("\t")
                        if meta.startswith("160000") and listed:
                            gitlink_paths.add(listed)

        unselected_untracked = present_untracked_paths - selected_untracked_paths
        clash = sorted(path for path in unselected_untracked
                       if path in restore_paths
                       or any(path.startswith(restore + "/") or restore.startswith(path + "/")
                              for restore in restore_paths))
        for entry in selected:
            blocked = ""
            if entry["kind"] == "untracked":
                target = root / entry["path"]
                parents = [root.joinpath(*entry["path"].split("/")[:i])
                           for i in range(1, len(entry["path"].split("/")))]
                if entry["sensitive"]:
                    blocked = "sensitive untracked files are never deleted"
                elif any(parent.is_symlink() for parent in parents):
                    blocked = "untracked path crosses a symlinked directory"
                elif not (target.is_symlink() or target.is_file()):
                    blocked = "untracked path is not a regular file or symlink"
            else:
                if not head:
                    blocked = "no HEAD commit to restore from"
                elif entry["path"] in gitlink_paths or entry.get("rename_from") in gitlink_paths:
                    blocked = "submodule (gitlink) changes cannot be discarded by path"
                else:
                    # Restoring must never silently overwrite untracked work
                    # that was not explicitly selected for deletion.
                    own = [path for path in (entry["path"], entry.get("rename_from", ""))
                           if path in restore_paths]
                    entry_clash = [path for path in clash
                                   if path in own or any(
                                       path.startswith(restore + "/")
                                       or restore.startswith(path + "/") for restore in own)]
                    if entry_clash:
                        blocked = ("untracked files would be overwritten: "
                                   + ", ".join(entry_clash[:5])
                                   + "; select them with include_untracked=true")
            if blocked:
                entry["blocked"] = blocked
        blocked_entries = [entry for entry in selected if entry.get("blocked")]
        branch_allowed = branch_write_allowed(project, branch)
        can_execute = branch_allowed and not blocked_entries

        index_state = ""
        if restore_paths:
            listing = run_git(project, ["--literal-pathspecs", "ls-files", "-s", "-z", "--",
                                        *restore_paths], output_limit=1_000_000)
            index_state = listing["output"] if listing["ok"] else "unavailable"
        fingerprint = hashlib.sha256(json.dumps({
            "project": project, "branch": branch, "head": head,
            "include_untracked": include_untracked,
            "selected": sorted([entry["kind"], entry["status"], entry["path"],
                                entry.get("rename_from", "")] for entry in selected),
            "restore_paths": sorted(restore_paths),
            "index": index_state,
            "worktree": {path: _worktree_fingerprint(root, path)
                         for path in sorted(set(restore_paths) | selected_untracked_paths)},
        }, sort_keys=True).encode()).hexdigest()
        required_confirmation = (
            f"DISCARD {project} {fingerprint[:12]}"
            + (" UNTRACKED" if selected_untracked else "")) if can_execute else None
        preview = {
            "ok": True,
            "project": project,
            "branch": branch,
            "branch_write_allowed": branch_allowed,
            "head": head or None,
            "check_only": check_only,
            "include_untracked": include_untracked,
            "changes": selected,
            "selected_count": len(selected),
            "tracked_count": len(selected) - len(selected_untracked),
            "untracked_selected_count": len(selected_untracked),
            "untracked_present_count": len(untracked),
            "remaining_count": len(entries) - len(selected),
            "blocked_count": len(blocked_entries),
            "can_execute": can_execute,
            "preview_fingerprint": fingerprint,
            "required_confirmation": required_confirmation,
            "ignored_files_touched": False,
            "git_operation_in_progress": operation_in_progress,
        }
        if check_only:
            preview["next_recommended_action"] = (
                "Review changes, then re-call with check_only=false and "
                "confirmation=required_confirmation to discard exactly this selection."
                if can_execute else
                "Resolve blocked entries or the branch guard before discarding.")
            return preview
        if not branch_allowed:
            audit("discard_local_changes", project, False, f"blocked branch {branch}")
            return _err("blocked_branch",
                        f"Blocked branch: {branch}; allowed: {', '.join(writable_branches(project))}",
                        stage="preflight", preview=preview)
        if blocked_entries:
            audit("discard_local_changes", project, False,
                  f"blocked entries={len(blocked_entries)}")
            return _err("discard_blocked", "Some selected changes cannot be discarded safely; "
                        "see preview.changes blocked reasons", stage="preflight", preview=preview)
        if confirmation.strip() != required_confirmation:
            return _err("preview_stale", "Confirmation does not match the current preview; "
                        "review preview.changes and use its required_confirmation",
                        stage="preflight", preview=preview)
        if not audit("discard_local_changes_preflight", project, True,
                     f"tracked={len(restore_paths)} untracked={len(selected_untracked)} "
                     f"fingerprint={fingerprint[:12]} branch={branch}"):
            return _err("audit_unavailable", "Audit log unavailable; discard blocked",
                        retryable=True, stage="audit")

        discarded_untracked: list[str] = []
        for entry in selected_untracked:
            target = root / entry["path"]
            try:
                target.unlink()
            except OSError as error:
                audit("discard_local_changes", project, False,
                      f"untracked delete failed {entry['path']}: {error}")
                return _err("discard_failed", f"Could not delete untracked {entry['path']}: {error}",
                            stage="discard", discarded_untracked=discarded_untracked,
                            outcome_unknown=True)
            discarded_untracked.append(entry["path"])
            parent = target.parent
            while parent != root and root in parent.parents:
                try:
                    parent.rmdir()  # only succeeds while empty
                except OSError:
                    break
                parent = parent.parent
        for start in range(0, len(restore_paths), 100):
            batch = restore_paths[start:start + 100]
            restored = run_git(project, ["--literal-pathspecs", "restore", "--source=HEAD",
                                         "--staged", "--worktree", "--", *batch])
            if not restored["ok"]:
                audit("discard_local_changes", project, False,
                      restored["error"] or "restore failed")
                return {**restored, "discarded_untracked": discarded_untracked,
                        "discarded_tracked": restore_paths[:start]}
        remaining, _ = _discard_status_entries(project)
        remaining = remaining or []
        still_selected = [entry for entry in remaining
                          if entry["path"] in set(restore_paths) | selected_untracked_paths
                          or entry.get("rename_from") in restore_paths]
        if still_selected:
            audit("discard_local_changes", project, False,
                  f"incomplete remaining={len(still_selected)}")
            return _err("discard_incomplete", "Some selected changes remain after discard",
                        stage="discard", remaining_changes=still_selected,
                        discarded_untracked=discarded_untracked,
                        discarded_tracked=restore_paths, outcome_unknown=True)
        audit("discard_local_changes", project, True,
              f"tracked={len(restore_paths)} untracked={len(discarded_untracked)} "
              f"fingerprint={fingerprint[:12]} branch={branch}")
        return {
            "ok": True,
            "project": project,
            "branch": branch,
            "head": head or None,
            "discarded_tracked": restore_paths,
            "discarded_untracked": discarded_untracked,
            "remaining_changes": remaining,
            "remaining_count": len(remaining),
            "git_operation_in_progress": operation_in_progress,
            "clean": not remaining and not operation_in_progress,
            "preview_fingerprint": fingerprint,
        }


@mcp.tool()
def apply_unified_patch(
    project: ProjectName,
    patch_text: str,
    check_only: bool = True,
) -> dict:
    """Check or apply a unified Git patch. Set check_only=false to modify files."""
    patch_text = patch_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if patch_text and not patch_text.endswith("\n"):
        patch_text += "\n"
    encoded_size = len(patch_text.encode("utf-8", errors="ignore"))
    if not patch_text or encoded_size > MAX_PATCH_BYTES:
        return _err("invalid_argument", "Patch must be 1 to 500000 bytes", stage="preflight")
    if "\x00" in patch_text or "diff --git " not in patch_text:
        return _err("invalid_patch", "Invalid unified Git patch", stage="preflight")
    # Scan only added lines: removing or editing beside an existing
    # secret must stay possible; context/deleted lines add nothing.
    added_text = "\n".join(
        line[1:] for line in patch_text.splitlines()
        if line.startswith("+") and not line.startswith("+++"))
    if _contains_secret(added_text):
        return _err("secret_detected", "Possible secret detected; patch blocked", stage="preflight")
    unsafe_markers = ("rename " + "from ", "rename " + "to ", "copy " + "from ", "copy " + "to ",
                      "GIT binary " + "patch", "Binary files ")
    if any(line.startswith(unsafe_markers) or re.fullmatch(r"(?:new file mode|old mode|new mode) (?:120000|160000)", line.strip())
           for line in patch_text.splitlines()):
        return _err("invalid_patch", "Rename, copy, binary, symlink and gitlink patches are blocked", stage="preflight")

    patch_paths: list[str] = []
    metadata_prefixes = ("+++ b/", "--- a/", "rename " + "from ", "rename to ", "copy " + "from ", "copy to ")
    for line in patch_text.splitlines():
        for prefix in metadata_prefixes:
            if line.startswith(prefix):
                value = line[len(prefix):].strip().strip('"')
                if value != "/dev/null":
                    patch_paths.append(value)
                break
        if line.startswith("diff --git "):
            try:
                fields = shlex.split(line)
            except ValueError:
                return _err("invalid_patch", "Invalid patch path metadata", stage="preflight")
            for value in fields[2:4]:
                patch_paths.append(value[2:] if value.startswith(("a/", "b/")) else value)

    invalid_paths = [
        path for path in patch_paths
        if not path or "\x00" in path or Path(path).is_absolute() or ".." in Path(path).parts
    ]
    if invalid_paths:
        return _err("invalid_patch", "Patch contains an invalid path", stage="preflight")
    if any(is_sensitive_path(path) for path in patch_paths):
        return _err("sensitive_path", "Patch touches a blocked sensitive path", stage="preflight")

    with project_lock(project):
        allowed, reason = guard_project(project, require_clean=True)
        if not allowed:
            audit("apply_patch", project, False, reason)
            return _err("blocked_branch" if reason.startswith("Blocked branch") else "dirty_worktree" if reason == "Working tree must be clean" else "preflight_failed", reason, stage="preflight")

        if not check_only and not audit("apply_patch_preflight", project, True, "write preflight"):
            return _err("audit_unavailable", "Audit log unavailable; patch blocked", retryable=True, stage="audit")
        temporary_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                prefix="dvpatch-",
                suffix=".diff",
                dir=str(PATCH_TMP_DIR),
                delete=False,
            ) as temporary:
                temporary.write(patch_text)
                temporary_path = temporary.name

            os.chmod(temporary_path, 0o600)
            check = run_git(
                project,
                ["apply", "--check", "--whitespace=error-all", temporary_path],
            )
            if not check["ok"]:
                raw_error = check["error"] or check["output"]
                category = "patch_check_failed"
                suggestion = "Read the latest target range and regenerate the patch."
                if "whitespace" in raw_error.lower():
                    category = "whitespace_error"
                    suggestion = "Remove whitespace errors and regenerate the patch."
                elif "corrupt patch" in raw_error.lower():
                    category = "invalid_patch"
                    suggestion = "Generate a complete unified Git patch with valid hunk counts."
                elif "patch does not apply" in raw_error.lower() or "while searching for" in raw_error.lower():
                    category = "stale_context"
                    suggestion = "Read the exact current file lines and regenerate the patch from that evidence."
                audit("check_patch", project, check["ok"], check["error"])
                return {**check, "diagnostic": {"category": category, "suggestion": suggestion}, "paths": list(dict.fromkeys(patch_paths))}
            if check_only:
                audit("check_patch", project, True, "Patch preflight passed")
                return {**check, "check_only": True, "paths": list(dict.fromkeys(patch_paths))}

            applied = run_git(
                project,
                ["apply", "--whitespace=error-all", temporary_path],
            )
            audit("apply_patch", project, applied["ok"], applied["error"])
            return applied
        finally:
            if temporary_path:
                Path(temporary_path).unlink(missing_ok=True)


@mcp.tool()
def apply_change_set(
    project: ProjectName,
    patch_text: str,
    check_only: bool = True,
    validation_profile: Literal["whitespace", "static"] = "static",
    expected_head: str = "",
    expected_sha256: dict[str, str] = {},
) -> dict:
    """Serialize SHA checks, diff review, patched-syntax check, apply, validation and rollback. check_only reviews and syntax-checks without applying."""
    if validation_profile not in {"whitespace", "static"}:
        return _err("invalid_argument", "Invalid validation profile")
    if any(line.startswith(("rename " + "from ", "copy " + "from ", "GIT binary " + "patch"))
           or re.fullmatch(r"(?:new file mode|old mode|new mode) (?:120000|160000)", line.strip())
           for line in patch_text.splitlines()):
        return _err("invalid_patch", "Transactional patches support regular text edits, additions and deletions only", stage="preflight")
    with project_lock(project):
        preflight = apply_unified_patch(project, patch_text, check_only=True)
        if not preflight.get("ok"):
            return {"ok": False, "stage": "preflight", "error_code": preflight.get("error_code", "patch_check_failed"), "retryable": False, "error": preflight.get("error", "Patch preflight failed"), "preflight": preflight}
        paths = list(dict.fromkeys(preflight.get("paths", [])))
        root = PROJECTS[project]["path"].resolve()
        if any(".git" in Path(path).parts or any(part.is_symlink() for part in [(root / path), *(root / path).parents] if part != root and root in part.parents) for path in paths):
            return _err("invalid_patch", "Unsafe patch path", stage="preflight")
        if expected_head:
            head = run_git(project, ["rev-parse", "HEAD"])
            if not head.get("ok") or head["output"].strip() != expected_head:
                return _err("source_changed", "HEAD changed; refresh the change context", stage="identity")
        for path, digest in expected_sha256.items():
            if path not in paths or not re.fullmatch(r"[0-9a-f]{64}", digest):
                return _err("invalid_argument", "Invalid expected file identity", stage="identity")
            candidate = root / path
            if not candidate.is_file() or hashlib.sha256(candidate.read_bytes()).hexdigest() != digest:
                return _err("source_changed", "Source changed; refresh the target range", stage="identity", path=path)
        added_paths = [path for path in paths if not (root / path).exists()]
        tracked_paths = [path for path in paths if path not in added_paths]
        review = _review_diff_text(patch_text, source="patch")
        syntax = ({"ok": True, "skipped": [], "checked": {}, "note": "validation_profile=whitespace"}
                  if validation_profile == "whitespace" else
                  _validate_patched_syntax(root, patch_text, paths, PATCH_TMP_DIR))
        if review["blocked"] or not syntax["ok"]:
            audit("apply_change_set_preflight", project, False,
                  "review block" if review["blocked"] else "syntax")
            return {"ok": False, "stage": "preflight_syntax",
                    "error_code": "review_blocked" if review["blocked"] else "syntax_error",
                    "retryable": False,
                    "error": "Diff review blocked the patch" if review["blocked"] else "Patched syntax validation failed",
                    "check_only": check_only, "paths": paths,
                    "review": review, "syntax": syntax,
                    "sha_guarded": bool(expected_head or expected_sha256)}
        if check_only:
            return {"ok": True, "stage": "preflight", "check_only": True, "validation_profile": validation_profile,
                    "paths": paths, "review": review, "syntax": syntax,
                    "sha_guarded": bool(expected_head or expected_sha256)}
        applied = apply_unified_patch(project, patch_text, check_only=False)
        if not applied.get("ok"):
            return {"ok": False, "stage": "apply", "error_code": applied.get("error_code", "apply_failed"), "retryable": False, "error": applied.get("error", "Patch apply failed"), "applied": applied}
        try:
            validation = validate_project(project, extra_paths=added_paths) if validation_profile == "static" else validate_changes(project, staged=False)
            diff = git_diff(project, staged=False)
        except Exception as error:
            validation = {"ok": False, "error": redact_github_text(str(error))[:500]}
            diff = {"ok": False, "error": "Validation raised; rollback required"}
        # Only this patch's own findings roll back; pre-existing unrelated
        # breakage is disclosed, not punished.
        patch_ok = bool(validation.get("ok"))
        if validation_profile == "static" and isinstance(validation.get("findings"), list):
            patch_findings = [f for f in validation["findings"] if f.get("path") in paths]
            pre_existing = [f for f in validation["findings"] if f.get("path") not in paths]
            patch_whitespace = run_git(project, ["diff", "--check", "--", *paths])
            patch_skipped = [p for p in validation.get("skipped_large_paths", []) if p in paths]
            validation["patch_findings"] = patch_findings
            validation["pre_existing_findings"] = pre_existing[:50]
            validation["pre_existing_count"] = len(pre_existing)
            patch_ok = not patch_findings and bool(patch_whitespace.get("ok")) and not patch_skipped
        if patch_ok and diff.get("ok"):
            audit("apply_change_set_validated", project, True, "validation passed")
            return {"ok": True, "stage": "validated", "paths": paths, "review": review, "syntax": syntax, "validation": validation,
                    "diff": diff, "added_paths": added_paths, "sha_guarded": bool(expected_head or expected_sha256)}
        rollback = []
        if tracked_paths:
            rollback.append(run_git(project, ["restore", "--worktree", "--", *tracked_paths]))
        for path in added_paths:
            try:
                (root / path).unlink(missing_ok=True)
            except OSError as error:
                rollback.append({"ok": False, "error": redact_github_text(str(error))[:500]})
        clean = run_git(project, ["status", "--porcelain"])
        clean_after_rollback = bool(clean.get("ok") and not clean.get("output", "").strip() and all(r.get("ok") for r in rollback))
        audit("apply_change_set_rollback", project, clean_after_rollback, validation.get("error", "validation failed"))
        return {"ok": False, "stage": "validation", "error_code": "validation_failed", "retryable": False, "error": "Validation failed; rollback attempted; check clean_after_rollback.",
                "validation": validation, "rollback": rollback, "clean_after_rollback": clean_after_rollback,
                "diff_before_rollback": diff}


@mcp.tool()
def commit_changes(project: ProjectName, message: str, expected_head: str = "", paths: list[str] = []) -> dict:
    """Validate and commit changes on the approved branch.

    Optional expected_head guards against a moved HEAD; optional paths
    commits exactly that subset (refusing pre-staged work outside it).
    Without them, all current changes are committed as before. Success
    returns head_before/head_after for timeout reconciliation.
    """
    clean_message = message.strip()
    if len(clean_message) < 5 or len(clean_message) > 120 or "\n" in clean_message or "\r" in clean_message:
        return _err("invalid_argument", "Commit message must be 5 to 120 characters", stage="commit")
    if _contains_secret(clean_message):
        return _err("secret_detected", "Possible secret detected; commit blocked", stage="commit")
    if expected_head and not re.fullmatch(r"[0-9a-f]{40,64}", expected_head):
        return _err("invalid_argument", "expected_head must be a commit SHA", stage="identity")
    requested = list(dict.fromkeys(paths))
    if len(requested) > 500 or any(not path or "\x00" in path or Path(path).is_absolute()
                                    or ".." in Path(path).parts or ".git" in Path(path).parts for path in requested):
        return _err("invalid_argument", "Invalid commit path", stage="commit")

    with project_lock(project):
        allowed, reason = guard_project(project, require_clean=False)
        if not allowed:
            audit("commit", project, False, reason)
            return _err("blocked_branch" if reason.startswith("Blocked branch") else "preflight_failed",
                        reason, stage="preflight")
        head_result = run_git(project, ["rev-parse", "HEAD"])
        head_before = head_result.get("output", "").strip() if head_result.get("ok") else ""
        if expected_head and head_before != expected_head:
            return _err("source_changed", "HEAD changed; refresh the change context",
                        stage="identity", head=head_before)
        if not audit("commit_preflight", project, True, "write preflight"):
            return _err("audit_unavailable", "Audit log unavailable; commit blocked", retryable=True, stage="audit")
        changed = changed_paths(project)
        if requested:
            unchanged = [path for path in requested if path not in changed]
            if unchanged:
                return _err("invalid_argument", "Commit paths must currently be changed",
                            stage="commit", unchanged_paths=unchanged)
            staged = run_git(project, ["diff", "--cached", "--name-only", "-z"], output_limit=1_000_000)
            staged_paths = [path for path in staged.get("output", "").split("\x00") if path]
            outside = [path for path in staged_paths if path not in requested]
            if outside:
                return _err("invalid_argument", "Other changes are already staged outside the requested paths",
                            stage="commit", staged_outside_paths=outside)
            commit_paths = requested
        else:
            commit_paths = changed
        if not commit_paths:
            return _err("invalid_argument", "There are no changes to commit", stage="commit")
        blocked = [path for path in commit_paths if is_sensitive_path(path)]
        if blocked:
            return _err("sensitive_path", "Sensitive files are blocked", stage="commit", blocked_paths=blocked)

        scope = ["--", *commit_paths] if requested else []
        whitespace = run_git(project, ["diff", "--check", *scope])
        if not whitespace["ok"]:
            return whitespace
        added = run_git(project, ["add", "-A", *scope])
        if not added["ok"]:
            return added
        staged_check = run_git(project, ["diff", "--cached", "--check", *scope])
        if not staged_check["ok"]:
            run_git(project, ["restore", "--staged", "--", *commit_paths])
            return staged_check
        secret_scan = run_git(
            project,
            ["grep", "--cached", "-n", "-E", "-e", GIT_SECRET_PATTERN, "--", *commit_paths],
            output_limit=1_000,
        )
        if secret_scan["exit_code"] == 0:
            run_git(project, ["restore", "--staged", "--", *commit_paths])
            audit("commit", project, False, "Secret marker detected")
            return _err("secret_detected", "Possible secret detected; commit blocked", stage="commit")
        if secret_scan["exit_code"] not in (0, 1):
            run_git(project, ["restore", "--staged", "--", *commit_paths])
            return secret_scan
        root = PROJECTS[project]["path"].resolve()
        for relative in commit_paths:
            candidate = root / relative
            try:
                if candidate.is_symlink() or not candidate.is_file():
                    continue
                encoded_found = _file_contains_secret(candidate)
            except OSError:
                run_git(project, ["restore", "--staged", "--",
                                  *commit_paths])
                audit("commit", project, False,
                      "Secret scan read failed")
                return _err("secret_scan_failed",
                            "Secret scan could not read a staged "
                            "file; commit blocked", stage="commit")
            if encoded_found:
                run_git(project, ["restore", "--staged", "--",
                                  *commit_paths])
                audit("commit", project, False,
                      "Encoded secret marker detected")
                return _err("secret_detected",
                            "Possible secret detected; commit "
                            "blocked", stage="commit")
        committed = run_git(project, ["-c", "user.name=Moory Worker", "-c", "user.email=moory@localhost",
                                      "commit", "--no-verify", "-m", clean_message])
        if not committed["ok"]:
            if not committed.get("outcome_unknown"):
                run_git(project, ["restore", "--staged", "--", *commit_paths])
            audit("commit", project, False, clean_message)
            return committed
        head_after = run_git(project, ["rev-parse", "HEAD"]).get("output", "").strip()
        audit("commit", project, True, clean_message)
        committed["head_before"] = head_before
        committed["head_after"] = head_after
        committed["committed_paths"] = commit_paths
        return committed

@mcp.tool()
def push_project(project: ProjectName) -> dict:
    """Push the approved branch without force. Requires a clean working tree."""
    with project_lock(project):
        allowed, reason = guard_project(project, require_clean=True)
        if not allowed:
            audit("push", project, False, reason)
            return _err("blocked_branch" if reason.startswith("Blocked branch") else "dirty_worktree" if reason == "Working tree must be clean" else "preflight_failed", reason, stage="preflight")

        if not audit("push_preflight", project, True, "write preflight"):
            return _err("audit_unavailable", "Audit log unavailable; push blocked", retryable=True, stage="audit")
        ok_branch, branch = current_branch(project)
        if not ok_branch:
            return _err("preflight_failed", branch, stage="preflight")
        pushed = run_git(project, ["push", "--set-upstream", "origin", branch], timeout=90, network=True)
        audit("push", project, pushed["ok"], pushed["error"])
        return pushed


@mcp.tool()
def github_health() -> dict:
    """Verify GitHub authentication, registered repository access, and rate limit."""
    try:
        token, token_info = github_installation_token()
        registered = sorted(str(config["repo"]) for config in PROJECTS.values())
        accessible: list[str] = []
        for repo in registered:
            _, raw, _ = _github_http(f"/repos/{repo}", token=token)
            item = json.loads(raw.decode("utf-8"))
            if item.get("full_name") == repo:
                accessible.append(repo)
        scope_matches_registry = bool(registered) and accessible == registered
        if token_info.get("auth_mode") == "github_app":
            _, raw, _ = _github_http("/installation/repositories?per_page=100", token=token)
            installed = json.loads(raw.decode("utf-8"))
            installed_repos = sorted(
                item.get("full_name") for item in installed.get("repositories", [])
                if isinstance(item, dict) and item.get("full_name")
            )
            # A GitHub App installation may expose more repositories than Moory
            # has registered. The registry remains the execution allowlist, so
            # health only needs every registered repository to be installed.
            scope_matches_registry = bool(registered) and set(registered).issubset(set(installed_repos))
        _, rate_raw, _ = _github_http("/rate_limit", token=token)
        rate = json.loads(rate_raw.decode("utf-8")).get("rate", {})
        return {
            "ok": scope_matches_registry, "authentication": "ok", "auth_mode": token_info.get("auth_mode"),
            "token_expires_at": token_info.get("expires_at"),
            "repository_selection": token_info.get("repository_selection"),
            "permissions": token_info.get("permissions"), "repositories": accessible,
            "scope_matches_registry": scope_matches_registry,
            "rate_limit": {"limit": rate.get("limit"), "remaining": rate.get("remaining"), "reset": rate.get("reset")},
        }
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_permission_diagnostics(project: ProjectName) -> dict:
    """Probe safe GitHub read capabilities and explain recommended write permissions without mutating data."""
    probes: dict[str, str] = {}
    try:
        repo = github_json(project, "")
        branch = str(repo.get("default_branch") or PROJECTS[project]["branch"])
        commit = github_json(project, "/commits/" + urllib.parse.quote(branch, safe=""))
        sha = str(commit.get("sha", ""))
        endpoints = {
            "metadata_read": "",
            "issues_read": "/issues",
            "pull_requests_read": "/pulls",
            "actions_read": "/actions/runs",
        }
        for name, suffix in endpoints.items():
            try:
                github_json(project, suffix, query={"per_page": 1} if suffix else None)
                probes[name] = "available"
            except Exception as error:
                probes[name] = "unavailable: " + redact_github_text(str(error))[:160]
        if sha:
            for name, suffix in {"checks_read": f"/commits/{sha}/check-runs", "statuses_read": f"/commits/{sha}/status"}.items():
                try:
                    github_json(project, suffix, query={"per_page": 1})
                    probes[name] = "available"
                except Exception as error:
                    probes[name] = "unavailable: " + redact_github_text(str(error))[:160]
        missing = [name for name, value in probes.items() if value.startswith("unavailable")]
        return {
            "ok": not missing,
            "project": project,
            "safe_read_probes": probes,
            "missing_read_capabilities": missing,
            "write_permissions": "Not probed because diagnostics must not mutate repositories.",
            "recommended_permissions": {"Metadata": "read", "Contents": "read/write", "Issues": "read/write", "Pull requests": "read/write", "Actions": "read/write", "Checks": "read", "Commit statuses": "read/write"},
        }
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_repo_summary(project: ProjectName) -> dict:
    """Read repository metadata and current open issue and pull request counts."""
    try:
        repo = github_json(project, "")
        pulls = github_json(project, "/pulls", query={"state": "open", "per_page": 100})
        issues = github_json(project, "/issues", query={"state": "open", "per_page": 100})
        issue_count = sum(1 for item in issues if "pull_request" not in item)
        return {
            "ok": True,
            "repository": repo.get("full_name"),
            "private": repo.get("private"),
            "archived": repo.get("archived"),
            "default_branch": repo.get("default_branch"),
            "visibility": repo.get("visibility"),
            "open_pull_requests": len(pulls),
            "open_issues": issue_count,
            "pushed_at": repo.get("pushed_at"),
            "updated_at": repo.get("updated_at"),
            "html_url": repo.get("html_url"),
        }
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_issues(
    project: ProjectName,
    state: Literal["open", "closed", "all"] = "open",
    limit: int = 20,
    page: int = 1,
) -> dict:
    """List repository issues, excluding pull requests."""
    try:
        safe_limit = max(1, min(limit, 100))
        safe_page = max(1, min(page, 1000))
        items = github_json(project, "/issues", query={"state": state, "per_page": safe_limit, "page": safe_page, "sort": "updated", "direction": "desc"})
        issues = [compact_issue(item) for item in items if "pull_request" not in item]
        return {"ok": True, "count": len(issues), "page": safe_page, "truncated": len(items) == safe_limit, "next_page": safe_page + 1 if len(items) == safe_limit else None, "issues": issues}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_issue(project: ProjectName, issue_number: int) -> dict:
    """Read one issue and up to 100 issue comments."""
    try:
        number = require_positive_id(issue_number, "issue_number")
        issue = github_json(project, f"/issues/{number}")
        if "pull_request" in issue:
            return {"ok": False, "error": "The requested number belongs to a pull request"}
        comments = github_json(project, f"/issues/{number}/comments", query={"per_page": 100})
        return {
            "ok": True,
            "issue": {**compact_issue(issue), "body": issue.get("body")},
            "comments": [
                {
                    "id": item.get("id"), "author": compact_user(item.get("user")),
                    "body": item.get("body"), "created_at": item.get("created_at"),
                    "updated_at": item.get("updated_at"), "html_url": item.get("html_url"),
                }
                for item in comments[:100]
            ],
        }
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_pull_requests(
    project: ProjectName,
    state: Literal["open", "closed", "all"] = "open",
    limit: int = 20,
    page: int = 1,
) -> dict:
    """List repository pull requests."""
    try:
        safe_limit = max(1, min(limit, 100))
        safe_page = max(1, min(page, 1000))
        items = github_json(project, "/pulls", query={"state": state, "per_page": safe_limit, "page": safe_page, "sort": "updated", "direction": "desc"})
        pulls = [compact_pull(item) for item in items[:safe_limit]]
        return {"ok": True, "count": len(pulls), "page": safe_page, "truncated": len(items) == safe_limit, "next_page": safe_page + 1 if len(items) == safe_limit else None, "pull_requests": pulls}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_pull_request(project: ProjectName, pull_number: int) -> dict:
    """Read a pull request, files, reviews, comments, checks, and commit status."""
    try:
        number = require_positive_id(pull_number, "pull_number")
        pull = github_json(project, f"/pulls/{number}")
        unavailable: dict[str, str] = {}

        def optional(name: str, suffix: str, default: Any, query: dict[str, Any] | None = None) -> Any:
            try:
                return github_json(project, suffix, query=query)
            except Exception as error:
                unavailable[name] = redact_github_text(str(error))[:300]
                return default

        files = optional("files", f"/pulls/{number}/files", [], {"per_page": 100})
        reviews = optional("reviews", f"/pulls/{number}/reviews", [], {"per_page": 100})
        issue_comments = optional("issue_comments", f"/issues/{number}/comments", [], {"per_page": 100})
        review_comments = optional("review_comments", f"/pulls/{number}/comments", [], {"per_page": 100})
        sha = str((pull.get("head") or {}).get("sha", ""))
        checks = optional("checks", f"/commits/{sha}/check-runs", {}, {"per_page": 100}) if sha else {}
        status = optional("statuses", f"/commits/{sha}/status", {}) if sha else {}
        return {
            "ok": True,
            "partial": bool(unavailable),
            "unavailable": unavailable,
            "pull_request": {**compact_pull(pull), "body": pull.get("body")},
            "files": [
                {
                    "filename": item.get("filename"), "status": item.get("status"),
                    "additions": item.get("additions"), "deletions": item.get("deletions"),
                    "changes": item.get("changes"), "blob_url": item.get("blob_url"),
                }
                for item in files[:100]
            ],
            "reviews": [
                {
                    "id": item.get("id"), "author": compact_user(item.get("user")),
                    "state": item.get("state"), "body": item.get("body"),
                    "submitted_at": item.get("submitted_at"), "commit_id": item.get("commit_id"),
                }
                for item in reviews[:100]
            ],
            "issue_comments": [
                {"id": item.get("id"), "author": compact_user(item.get("user")), "body": item.get("body"), "created_at": item.get("created_at"), "html_url": item.get("html_url")}
                for item in issue_comments[:100]
            ],
            "review_comments": [
                {"id": item.get("id"), "author": compact_user(item.get("user")), "body": item.get("body"), "path": item.get("path"), "line": item.get("line"), "created_at": item.get("created_at"), "html_url": item.get("html_url")}
                for item in review_comments[:100]
            ],
            "checks": [
                {"id": item.get("id"), "name": item.get("name"), "status": item.get("status"), "conclusion": item.get("conclusion"), "started_at": item.get("started_at"), "completed_at": item.get("completed_at"), "details_url": item.get("details_url")}
                for item in checks.get("check_runs", [])[:100]
            ],
            "combined_status": status.get("state"),
            "statuses": [
                {"context": item.get("context"), "state": item.get("state"), "description": item.get("description"), "target_url": item.get("target_url")}
                for item in status.get("statuses", [])[:100]
            ],
        }
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def release_readiness(project: ProjectName, tag_name: str = "") -> dict:
    """Check local Git state, remote divergence, latest CI, changelog, and optional tag availability without mutation."""
    config = PROJECTS.get(project)
    if config is None:
        return {"ok": False, "error": "Unknown project"}
    tag = tag_name.strip()
    if tag and (len(tag) > 150 or not re.fullmatch(r"[A-Za-z0-9._/+\-]+", tag)):
        return {"ok": False, "error": "Invalid tag name"}
    status = run_git(project, ["status", "--porcelain"])
    branch_result = run_git(project, ["branch", "--show-current"])
    branch_ok = branch_result.get("ok") and branch_result.get("output", "").strip() == config["branch"]
    head_result = run_git(project, ["rev-parse", "HEAD"])
    head_sha = head_result.get("output", "").strip() if head_result.get("ok") else ""
    sync = run_git(project, ["rev-list", "--left-right", "--count", f"HEAD...origin/{config['branch']}"])
    ahead = behind = 0
    if sync.get("ok"):
        try:
            left, right = sync.get("output", "0 0").split()
            ahead, behind = int(left), int(right)
        except (ValueError, TypeError):
            pass
    changelog = run_git(project, ["ls-files", "--error-unmatch", "--", "CHANGELOG.md"])
    partial = False
    latest: dict[str, Any] | None = None
    try:
        data = github_json(project, "/actions/runs", query={"branch": config["branch"], "per_page": 1})
        runs = data.get("workflow_runs", [])
        if runs:
            latest = compact_run(runs[0])
    except Exception:
        partial = True
    tag_exists = False
    if tag:
        tags = run_git(project, ["tag", "--list", tag])
        tag_exists = bool(tags.get("output", "").strip())
        remote_tags = run_git(project, ["ls-remote", "--tags", "origin", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"], timeout=90)
        tag_exists = tag_exists or bool(remote_tags.get("output", "").strip())
    release_exists = False
    if tag:
        try:
            releases = github_json(project, "/releases", query={"per_page": 100})
            release_exists = any(str(item.get("tag_name", "")) == tag for item in releases)
        except Exception:
            partial = True
    changelog_mentions_tag = True
    if tag and changelog.get("ok"):
        try:
            changelog_mentions_tag = tag.lstrip("v") in (config["path"] / "CHANGELOG.md").read_text(encoding="utf-8")
        except OSError:
            changelog_mentions_tag = False
    checks = {
        "allowed_branch": bool(branch_ok),
        "clean_worktree": bool(status.get("ok") and not status.get("output", "").strip()),
        "remote_fully_synced": bool(sync.get("ok") and ahead == 0 and behind == 0),
        "latest_ci_success": bool(latest and latest.get("status") == "completed" and latest.get("conclusion") == "success"),
        "latest_ci_matches_head": bool(latest and head_sha and latest.get("head_sha") == head_sha),
        "changelog_present": bool(changelog.get("ok")),
        "changelog_mentions_tag": changelog_mentions_tag,
        "tag_available": not tag_exists,
        "github_release_available": not release_exists,
    }
    ready = all(checks.values())
    return {
        "ok": True,
        "partial": partial,
        "project": project,
        "tag": tag or None,
        "checks": checks,
        "ahead": ahead,
        "behind": behind,
        "latest_workflow": latest,
        "ready": ready,
        "next_recommended_action": "Create a draft release only after every check is true." if ready else "Resolve failed readiness checks before releasing.",
    }


@mcp.tool()
def github_list_releases(project: ProjectName, limit: int = 20, page: int = 1) -> dict:
    """List releases and their assets."""
    try:
        safe_limit = max(1, min(limit, 100))
        safe_page = max(1, min(page, 1000))
        items = github_json(project, "/releases", query={"per_page": safe_limit, "page": safe_page})
        releases = [compact_release(item) for item in items[:safe_limit]]
        return {"ok": True, "count": len(releases), "page": safe_page, "truncated": len(items) == safe_limit, "next_page": safe_page + 1 if len(items) == safe_limit else None, "releases": releases}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_release(project: ProjectName, tag_name: str) -> dict:
    """Read one release by exact tag, including release notes and assets."""
    try:
        tag = tag_name.strip()
        if not tag or len(tag) > 150 or not re.fullmatch(r"[A-Za-z0-9._/+\-]+", tag):
            return {"ok": False, "error": "Invalid tag name"}
        try:
            item = github_json(project, "/releases/tags/" + urllib.parse.quote(tag, safe=""))
        except Exception as tag_error:
            items = github_json(project, "/releases", query={"per_page": 100})
            item = next((release for release in items if str(release.get("tag_name", "")) == tag), None)
            if item is None:
                raise tag_error
        return {"ok": True, "release": {**compact_release(item), "body": item.get("body")}}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_workflow_runs(
    project: ProjectName,
    branch: str = "",
    status: str = "",
    limit: int = 20,
    page: int = 1,
) -> dict:
    """List GitHub Actions workflow runs with optional branch and status filters."""
    allowed_statuses = {"", "queued", "in_progress", "completed", "requested", "waiting", "pending", "action_required", "cancelled", "failure", "neutral", "skipped", "stale", "success", "timed_out"}
    try:
        if status not in allowed_statuses:
            return {"ok": False, "error": "Invalid workflow status filter"}
        if branch and (len(branch) > 200 or not re.fullmatch(r"[A-Za-z0-9._/\-]+", branch)):
            return {"ok": False, "error": "Invalid branch filter"}
        safe_limit = max(1, min(limit, 100))
        safe_page = max(1, min(page, 1000))
        data = github_json(project, "/actions/runs", query={"branch": branch, "status": status, "per_page": safe_limit, "page": safe_page})
        runs = [compact_run(item) for item in data.get("workflow_runs", [])[:safe_limit]]
        return {"ok": True, "total_count": data.get("total_count"), "count": len(runs), "page": safe_page, "truncated": len(runs) == safe_limit, "next_page": safe_page + 1 if len(runs) == safe_limit else None, "workflow_runs": runs}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_workflow_run(project: ProjectName, run_id: int) -> dict:
    """Read one workflow run, its jobs, steps, and artifacts."""
    try:
        run = require_positive_id(run_id, "run_id")
        item = github_json(project, f"/actions/runs/{run}")
        jobs_data = github_json(project, f"/actions/runs/{run}/jobs", query={"per_page": 100})
        artifacts_data = github_json(project, f"/actions/runs/{run}/artifacts", query={"per_page": 100})
        jobs = []
        for job in jobs_data.get("jobs", [])[:100]:
            jobs.append({
                "id": job.get("id"), "name": job.get("name"), "status": job.get("status"),
                "conclusion": job.get("conclusion"), "started_at": job.get("started_at"),
                "completed_at": job.get("completed_at"), "html_url": job.get("html_url"),
                "steps": [
                    {"number": step.get("number"), "name": step.get("name"), "status": step.get("status"), "conclusion": step.get("conclusion"), "started_at": step.get("started_at"), "completed_at": step.get("completed_at")}
                    for step in job.get("steps", [])[:100]
                ],
            })
        artifacts = [
            {"id": artifact.get("id"), "name": artifact.get("name"), "size_in_bytes": artifact.get("size_in_bytes"), "expired": artifact.get("expired"), "created_at": artifact.get("created_at"), "expires_at": artifact.get("expires_at"), "archive_download_url": artifact.get("archive_download_url")}
            for artifact in artifacts_data.get("artifacts", [])[:100]
        ]
        return {"ok": True, "workflow_run": compact_run(item), "jobs": jobs, "artifacts": artifacts}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


def _download_actions_log_snapshot(project: ProjectName, run_id: int, contains: str = "") -> dict:
    run = require_positive_id(run_id, "run_id")
    if len(contains) > 200:
        raise ValueError("Log filter must be at most 200 characters")
    repo = github_repo(project)
    token, _ = github_installation_token()
    _, raw, _ = _github_http(
        f"/repos/{repo}/actions/runs/{run}/logs", token=token,
        accept="application/vnd.github+json", maximum_bytes=MAX_GH_LOG_ZIP_BYTES,
    )
    collected = []
    query = contains.lower().strip()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = [item for item in archive.infolist() if not item.is_dir()]
        if len(members) > 200 or sum(item.file_size for item in members) > MAX_GH_LOG_TEXT_BYTES:
            raise ValueError("Expanded Actions logs exceed the configured size limit; no partial scan was presented as complete")
        for member in sorted(members, key=lambda item: item.filename):
            if member.file_size > 5_000_000:
                raise ValueError("An Actions log file exceeds the configured size limit")
            # Redact whole files so multiline private keys cannot leak between pages.
            text = redact_github_text(archive.read(member).decode("utf-8", errors="replace"))
            for line in text.splitlines():
                if not query or query in line.lower():
                    collected.append(f"[{redact_github_text(member.filename)}] {line}")
    output = "\n".join(collected)
    return {"output": output, "files_scanned": len(members), "matching_lines": len(collected),
            "source_sha256": hashlib.sha256(output.encode("utf-8")).hexdigest()}


def _actions_log_snapshot(project: ProjectName, run_id: int, contains: str = "") -> dict:
    run = require_positive_id(run_id, "run_id")
    if len(contains) > 200:
        raise ValueError("Log filter must be at most 200 characters")
    repo = github_repo(project)
    token, _ = github_installation_token()
    # Authorization is rechecked before every cache lookup. Never serve a snapshot
    # after a failed access check, even when its TTL has not expired.
    _, raw, _ = _github_http(f"/repos/{repo}/actions/runs/{run}", token=token, maximum_bytes=MAX_GH_JSON_BYTES)
    try:
        run_info = json.loads(raw)
    except (ValueError, UnicodeError):
        run_info = {}
    if not isinstance(run_info, dict):
        run_info = {}
    cacheable = run_info.get("status") == "completed" and all(k in run_info for k in ("run_attempt", "updated_at", "head_sha"))
    key = (project, repo, run, hashlib.sha256(token.encode()).hexdigest(), run_info.get("run_attempt"), run_info.get("updated_at"), run_info.get("head_sha"), hashlib.sha256(contains.lower().strip().encode()).hexdigest())
    now = time.monotonic()
    with LOG_CACHE_LOCK:
        for stale in [k for k, v in LOG_SNAPSHOT_CACHE.items() if v["expires"] <= now]:
            del LOG_SNAPSHOT_CACHE[stale]
        if cacheable and key in LOG_SNAPSHOT_CACHE:
            LOG_SNAPSHOT_CACHE.move_to_end(key)
            return {**LOG_SNAPSHOT_CACHE[key]["value"], "cache": {"hit": True, "ttl_seconds": LOG_CACHE_TTL}}
    value = _download_actions_log_snapshot(project, run_id, contains)
    size = len(value.get("output", "").encode("utf-8"))
    # A credential can rotate while the download runs; don't store under an old identity.
    current_token, _ = github_installation_token()
    if cacheable and current_token == token and size <= LOG_CACHE_ENTRY_MAX_BYTES:
        with LOG_CACHE_LOCK:
            LOG_SNAPSHOT_CACHE[key] = {"value": dict(value), "bytes": size, "expires": time.monotonic() + LOG_CACHE_TTL}
            LOG_SNAPSHOT_CACHE.move_to_end(key)
            while len(LOG_SNAPSHOT_CACHE) > LOG_CACHE_MAX_ENTRIES or sum(v["bytes"] for v in LOG_SNAPSHOT_CACHE.values()) > LOG_CACHE_MAX_BYTES:
                LOG_SNAPSHOT_CACHE.popitem(last=False)
    return {**value, "cache": {"hit": False, "eligible": cacheable and size <= LOG_CACHE_ENTRY_MAX_BYTES, "ttl_seconds": LOG_CACHE_TTL}}


@mcp.tool()
def github_get_actions_log(
    project: ProjectName,
    run_id: int,
    tail_lines: int = 300,
    contains: str = "",
    start_offset: int = -1,
    maximum_chars: int = 20_000,
    expected_sha256: str = "",
) -> dict:
    """Read bounded redacted logs; start_offset=0 pages the full source, including very long lines."""
    try:
        source = _actions_log_snapshot(project, run_id, contains)
        text = source.pop("output")
        digest = source["source_sha256"]
        if expected_sha256 and digest != expected_sha256:
            return {"ok": False, "error": "Log source changed; restart at offset zero", "source_sha256": digest}
        if start_offset < -1 or start_offset > len(text):
            return {"ok": False, "error": "Invalid log cursor"}
        if start_offset == -1:
            selected = "\n".join(text.splitlines()[-max(1, min(tail_lines, 500)):])
            start = len(text) - len(selected)
        else:
            start = start_offset
        output = text[start:start + max(1, min(maximum_chars, 100_000))]
        end = start + len(output)
        return {"ok": True, **source, "output": output, "returned_lines": len(output.splitlines()),
                "total_characters": len(text), "start_offset": start,
                "truncated": start > 0 or end < len(text),
                "next_cursor": {"start_offset": end, "expected_sha256": digest} if end < len(text) else None,
                "full_evidence_request": {"project": project, "run_id": run_id, "contains": contains, "start_offset": 0, "expected_sha256": digest}}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


# --- CI root-cause summary ---------------------------------------------------
# Input is the already-redacted snapshot text ([file] prefix per line).
# Pure: returns causes with char offsets; caller builds evidence requests.

_CI_TS_RE = re.compile(r"^\d{4}-\d\d-\d\dT[0-9:.]+Z\s*")
_CI_PYTEST_RE = re.compile(
    r"^(FAILED|ERROR)\s+(\S+?\.py(?:::[\w.\[\]-]+)+)\s*(?:-\s*(.*))?$")
_CI_PYTEST_LOC_RE = re.compile(
    r"^(\S+?\.py):(\d+):\s+(\w*(?:Error|Exception|Failure)\b.*)$")
_CI_KOTLIN_RE = re.compile(
    r"^e:\s+(?:file://)?(\S+?\.(?:kt|kts)):(\d+)(?::(\d+))?:?\s+(?:error:\s*)?(.*)$")
_CI_JAVA_RE = re.compile(
    r"^(?:\[ERROR\]\s*)?(\S+?\.java):(?:\[(\d+),(\d+)\]|(\d+)):\s*"
    r"(?:error:\s*)?(.*)$")
_CI_GRADLE_TASK_RE = re.compile(
    r"Execution failed for task '([^']+)'\.?\s*(.*)$")
_CI_GENERIC_RE = re.compile(
    r"\b(error|failed|failure|exception|traceback|fatal|panic|timed out)\b",
    re.IGNORECASE)
_CI_NOISE_RE = re.compile(
    r"Process completed with exit code|BUILD FAILED|Task :\S+ FAILED\s*$"
    r"|^##\[error\]Process completed", re.IGNORECASE)


def _ci_clean_line(raw: str) -> str:
    line = re.sub(r"^\[[^\]]+\]\s*", "", raw)          # snapshot [file] prefix
    line = _CI_TS_RE.sub("", line)                     # Actions timestamp
    return re.sub(r"^##\[(?:error|warning)\]\s*", "", line).strip()


def _ci_short_path(path: str) -> str:
    path = path.replace("\\", "/")
    for marker in ("/src/", "src/"):
        if marker in path:
            return "src/" + path.split(marker, 1)[1]
    parts = [p for p in path.split("/") if p]
    return "/".join(parts[-4:]) if len(parts) > 4 else path


def _ci_root_causes(text: str, *, max_causes: int = CI_MAX_CAUSES,
                    budget_chars: int = CI_SUMMARY_BUDGET_CHARS) -> dict:
    lines = text.splitlines()
    offsets, pos = [], 0
    for raw in text.splitlines(keepends=True):
        offsets.append(pos); pos += len(raw)
    clean = [_ci_clean_line(raw) for raw in lines]
    # pytest assertion detail: "E   assert ..." under "____ test_x ____"
    assert_detail: dict[str, str] = {}
    current_test = ""
    for line in clean:
        header = re.match(r"^_{3,}\s+(.+?)\s+_{3,}$", line)
        if header:
            current_test = header.group(1)
        elif current_test and line.startswith("E ") and \
                current_test not in assert_detail:
            assert_detail[current_test] = line[2:].strip()
    candidates: list[dict[str, Any]] = []

    def add(rank: int, index: int, parser: str, confidence: str,
            message: str, file: str = "", line_no: int | None = None,
            column: int | None = None, test: str = "") -> None:
        message = _mask_sensitive_text(message.strip())[0][:240]
        if not message:
            return
        cause: dict[str, Any] = {
            "parser": parser, "confidence": confidence, "message": message,
            "log_line": index + 1,
            "evidence_offset": offsets[index] if index < len(offsets) else 0}
        if file:
            cause["file"] = _ci_short_path(file)[:160]
        if line_no is not None:
            cause["line"] = line_no
        if column is not None:
            cause["column"] = column
        if test:
            cause["test"] = test[:160]
        cause["_rank"] = rank
        candidates.append(cause)

    for i, line in enumerate(clean):
        if not line or _CI_NOISE_RE.search(line):
            continue
        m = _CI_PYTEST_RE.match(line)
        if m:
            node, detail = m.group(2), (m.group(3) or "").strip()
            test_name = node.rsplit("::", 1)[-1]
            if not detail:
                detail = assert_detail.get(test_name, "")
            add(0, i, "pytest", "high", detail or f"{m.group(1)} {node}",
                file=node.split("::")[0], test=node)
            continue
        m = _CI_KOTLIN_RE.match(line)
        if m:
            add(0, i, "kotlin_compile", "high", m.group(4), file=m.group(1),
                line_no=int(m.group(2)),
                column=int(m.group(3)) if m.group(3) else None)
            continue
        m = _CI_JAVA_RE.match(line) if ".java" in line else None
        if m and ("error" in line or "[ERROR]" in line):
            add(0, i, "java_compile", "high", m.group(5), file=m.group(1),
                line_no=int(m.group(2) or m.group(4)),
                column=int(m.group(3)) if m.group(3) else None)
            continue
        m = _CI_PYTEST_LOC_RE.match(line)
        if m:
            add(1, i, "pytest_assertion", "medium", m.group(3),
                file=m.group(1), line_no=int(m.group(2)))
            continue
        m = _CI_GRADLE_TASK_RE.search(line)
        if m:
            detail = m.group(2).strip()
            for nxt in clean[i + 1:i + 4]:  # "> cause" lines follow
                if nxt.startswith(">"):
                    detail = (detail + " " + nxt.lstrip("> ")).strip()
                    break
            add(2, i, "gradle_task", "medium",
                f"task {m.group(1)}: {detail}".strip(": "), test=m.group(1))
            continue
        if line.startswith("* What went wrong:"):
            detail = next((n for n in clean[i + 1:i + 4] if n), "")
            add(1, i, "gradle_what_went_wrong", "medium", detail)
            continue
        if _CI_GENERIC_RE.search(line):
            add(3, i, "generic", "low", line)
    # Wrappers duplicate the real cause: drop gradle_task/what-went-wrong
    # when a compile/pytest cause exists, and pytest_assertion when the
    # FAILED summary already covers that file.
    if any(c["_rank"] == 0 for c in candidates):
        candidates = [c for c in candidates if c["parser"] not in
                      {"gradle_task", "gradle_what_went_wrong"}]
    if any(c["_rank"] < 3 for c in candidates):  # generic is fallback only
        candidates = [c for c in candidates if c["parser"] != "generic"]
    pytest_files = {c.get("file") for c in candidates
                    if c["parser"] == "pytest"}
    candidates = [c for c in candidates
                  if not (c["parser"] == "pytest_assertion"
                          and c.get("file") in pytest_files)]
    # Specific parsers beat generic noise; within a rank, first wins.
    candidates.sort(key=lambda c: (c["_rank"], c["log_line"]))
    seen: set[tuple] = set()
    causes: list[dict[str, Any]] = []
    for cause in candidates:
        key = (cause["parser"], cause.get("file", ""), cause.get("line"),
               cause.get("test", ""),
               re.sub(r"\d+", "#", cause["message"].casefold())[:120])
        if key in seen:
            continue
        seen.add(key)
        causes.append(cause)
    total = len(causes)
    causes = causes[:max(0, max_causes)]
    for cause in causes:
        cause.pop("_rank", None)
    truncated = total > len(causes)
    while causes and len(json.dumps(causes, ensure_ascii=False)) > budget_chars:
        if len(causes) > 1:
            causes.pop(); truncated = True
        else:
            causes[0]["message"] = causes[0]["message"][:120]
            break
    return {"root_causes": causes, "total_candidates": total,
            "causes_omitted": total - len(causes), "truncated": truncated,
            "summary_chars": len(json.dumps(causes, ensure_ascii=False)),
            "budget_chars": budget_chars,
            "note": "Parsed heuristically; verify against full evidence."}


@mcp.tool()
def inspect_ci_failure(
    project: ProjectName,
    run_id: int,
    detail: Literal["summary", "evidence", "full"] = "summary",
) -> dict:
    """Scan bounded logs; summary returns up to 3 parsed root causes (pytest/Gradle/Kotlin) plus an exact full-evidence cursor."""
    if detail not in DETAIL_LEVELS:
        return {"ok": False, "error": "Invalid detail level"}
    data = github_get_workflow_run(project, run_id)
    if not data.get("ok"):
        return data
    failed_jobs = []
    for job in data.get("jobs", []):
        failed_steps = [step for step in job.get("steps", []) if step.get("conclusion") in {"failure", "timed_out", "cancelled", "action_required"}]
        if job.get("conclusion") in {"failure", "timed_out", "cancelled", "action_required"} or failed_steps:
            failed_jobs.append({"id": job.get("id"), "name": job.get("name"), "conclusion": job.get("conclusion"), "html_url": job.get("html_url"), "failed_steps": failed_steps})
    result = {"ok": True, "partial": False, "detail": detail, "available_detail_levels": list(DETAIL_LEVELS),
              "workflow_run": data.get("workflow_run"), "failed_jobs": failed_jobs, "truncated": False,
              "next_recommended_action": "Request evidence before editing; full logs are available through github_get_actions_log start_offset=0."}
    try:
        source = _actions_log_snapshot(project, run_id)
        text = source.pop("output")
    except Exception as error:
        result.update({"partial": True, "root_causes": [],
                       "unavailable": {"logs": redact_github_text(str(error))[:500]}})
        return result
    causes = _ci_root_causes(text)
    for cause in causes["root_causes"]:
        cause["evidence_request"] = {"project": project, "run_id": run_id,
                                     "start_offset": cause.pop("evidence_offset"),
                                     "expected_sha256": source["source_sha256"]}
    result.update(causes)
    result["source"] = source
    result["full_evidence_request"] = {"project": project, "run_id": run_id, "start_offset": 0,
                                       "expected_sha256": source["source_sha256"]}
    if detail == "summary":
        return result
    try:
        raw_lines = text.splitlines()
        pattern = re.compile(r"\b(error|failed|failure|exception|traceback|fatal|panic|timed out)\b", re.IGNORECASE)
        seen = set()
        groups = []
        total_groups = 0
        shortened = False
        budget = 16_000 if detail == "evidence" else 50_000
        limit = 20 if detail == "evidence" else 60
        for index, line in enumerate(raw_lines):
            normalized = re.sub(r"\d{4}-\d\d-\d\dT[0-9:.]+Z", "[timestamp]", line)
            normalized = re.sub(r"\s+", " ", normalized).strip().casefold()
            if not pattern.search(line) or normalized in seen:
                continue
            seen.add(normalized)
            total_groups += 1
            if len(groups) >= limit or budget <= 0:
                continue
            context = "\n".join(raw_lines[max(0, index - 1):index + 2])
            bounded = context[:min(1500, budget)]
            message = line[:500]
            shortened = shortened or len(bounded) < len(context) or len(message) < len(line)
            groups.append({"line": index + 1, "message": message, "context": bounded,
                           "truncated": len(bounded) < len(context) or len(message) < len(line)})
            budget -= len(bounded) + len(message)
        result.update({"error_groups": groups, "total_error_groups": total_groups,
                       "groups_omitted": total_groups - len(groups), "source": source,
                       "truncated": shortened or total_groups > len(groups),
                       "full_evidence_request": {"project": project, "run_id": run_id, "start_offset": 0, "expected_sha256": source["source_sha256"]}})
    except Exception as error:
        result.update({"partial": True, "unavailable": {"logs": redact_github_text(str(error))[:500]}})
    return result


@mcp.tool()
def github_list_artifacts(project: ProjectName, run_id: int, limit: int = 50, page: int = 1) -> dict:
    """List artifacts produced by one workflow run."""
    try:
        run = require_positive_id(run_id, "run_id")
        safe_limit = max(1, min(limit, 100))
        safe_page = max(1, min(page, 1000))
        data = github_json(project, f"/actions/runs/{run}/artifacts", query={"per_page": safe_limit, "page": safe_page})
        artifacts = [
            {"id": item.get("id"), "name": item.get("name"), "size_in_bytes": item.get("size_in_bytes"), "expired": item.get("expired"), "created_at": item.get("created_at"), "expires_at": item.get("expires_at"), "archive_download_url": item.get("archive_download_url")}
            for item in data.get("artifacts", [])[:safe_limit]
        ]
        return {"ok": True, "total_count": data.get("total_count"), "count": len(artifacts), "page": safe_page, "truncated": len(artifacts) == safe_limit, "next_page": safe_page + 1 if len(artifacts) == safe_limit else None, "artifacts": artifacts}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_create_issue(
    project: ProjectName,
    title: str,
    body: str = "",
    labels: list[str] = [],
) -> dict:
    """Create a non-duplicate issue in an approved repository."""
    try:
        clean_title = validate_title(title)
        clean_body = validate_body(body)
        clean_labels = validate_labels(labels)
        existing = github_json(project, "/issues", query={"state": "all", "per_page": 100})
        for item in existing:
            if "pull_request" not in item and str(item.get("title", "")).strip().casefold() == clean_title.casefold():
                return {"ok": False, "error": "Issue with the same title already exists", "existing_issue": compact_issue(item)}
        with project_lock(project):
            result = github_write_json(
                project, "/issues", method="POST",
                body={"title": clean_title, "body": clean_body, "labels": clean_labels},
                audit_action="github_create_issue",
            )
        return {"ok": True, "status": result["status"], "issue": {**compact_issue(result["data"]), "body": result["data"].get("body")}}
    except Exception as error:
        audit("github_create_issue", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_update_issue(
    project: ProjectName,
    issue_number: int,
    title: str | None = None,
    body: str | None = None,
    state: Literal["open", "closed"] | None = None,
    state_reason: Literal["completed", "not_planned", "reopened"] | None = None,
    labels: list[str] | None = None,
) -> dict:
    """Update an issue. Closing always requires a valid state reason."""
    try:
        number = require_positive_id(issue_number, "issue_number")
        current = github_json(project, f"/issues/{number}")
        if "pull_request" in current:
            return {"ok": False, "error": "The requested number belongs to a pull request"}
        payload: dict[str, Any] = {}
        if title is not None: payload["title"] = validate_title(title)
        if body is not None: payload["body"] = validate_body(body)
        if labels is not None: payload["labels"] = validate_labels(labels)
        if state is not None:
            payload["state"] = state
            if state == "closed":
                if state_reason not in {"completed", "not_planned"}:
                    return {"ok": False, "error": "Closing an issue requires state_reason completed or not_planned"}
                payload["state_reason"] = state_reason
            elif state_reason == "reopened":
                payload["state_reason"] = "reopened"
        if not payload:
            return {"ok": False, "error": "No issue updates were supplied"}
        with project_lock(project):
            result = github_write_json(project, f"/issues/{number}", method="PATCH", body=payload, audit_action="github_update_issue")
        return {"ok": True, "status": result["status"], "issue": {**compact_issue(result["data"]), "body": result["data"].get("body")}}
    except Exception as error:
        audit("github_update_issue", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_comment_issue(project: ProjectName, issue_number: int, body: str) -> dict:
    """Add a non-duplicate comment to an issue."""
    try:
        number = require_positive_id(issue_number, "issue_number")
        clean_body = validate_body(body, 30_000)
        if not clean_body:
            return {"ok": False, "error": "Comment body cannot be empty"}
        issue = github_json(project, f"/issues/{number}")
        if "pull_request" in issue:
            return {"ok": False, "error": "Use github_comment_pull_request for pull requests"}
        duplicate = duplicate_comment(project, number, clean_body)
        if duplicate: return duplicate
        with project_lock(project):
            result = github_write_json(project, f"/issues/{number}/comments", method="POST", body={"body": clean_body}, audit_action="github_comment_issue")
        item = result["data"]
        return {"ok": True, "status": result["status"], "comment": {"id": item.get("id"), "body": item.get("body"), "author": compact_user(item.get("user")), "html_url": item.get("html_url")}}
    except Exception as error:
        audit("github_comment_issue", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_create_pull_request(
    project: ProjectName,
    title: str,
    head: str,
    base: str = "main",
    body: str = "",
    draft: bool = True,
) -> dict:
    """Create a non-duplicate pull request. New pull requests default to draft."""
    try:
        clean_title = validate_title(title)
        clean_head = validate_ref(head, "head branch")
        clean_base = validate_ref(base, "base branch")
        clean_body = validate_body(body)
        existing = github_json(project, "/pulls", query={"state": "open", "head": f"{github_repo(project).split('/', 1)[0]}:{clean_head}", "base": clean_base, "per_page": 100})
        if existing:
            return {"ok": False, "error": "An open pull request already exists for these branches", "existing_pull_request": compact_pull(existing[0])}
        with project_lock(project):
            result = github_write_json(
                project, "/pulls", method="POST",
                body={"title": clean_title, "head": clean_head, "base": clean_base, "body": clean_body, "draft": bool(draft)},
                audit_action="github_create_pull_request",
            )
        return {"ok": True, "status": result["status"], "pull_request": {**compact_pull(result["data"]), "body": result["data"].get("body")}}
    except Exception as error:
        audit("github_create_pull_request", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_mark_pull_request_ready(
    project: ProjectName,
    pull_number: int,
    confirmation: str = "",
) -> dict:
    """Mark a draft pull request ready for review with the agent-supplied operation marker READY PR #number."""
    try:
        number = require_positive_id(pull_number, "pull_number")
        if confirmation.strip() != f"READY PR #{number}":
            return {"ok": False, "error": f"Marking ready requires confirmation: READY PR #{number}"}
        owner, repo = github_repo(project).split("/", 1)
        query = "query($owner:String!,$repo:String!,$number:Int!){repository(owner:$owner,name:$repo){pullRequest(number:$number){id number state isDraft url}}}"
        pull = (github_graphql(project, query, {"owner": owner, "repo": repo, "number": number}).get("repository") or {}).get("pullRequest")
        if not pull:
            return {"ok": False, "error": "Pull request was not found"}
        if pull.get("state") != "OPEN":
            return {"ok": False, "error": "Pull request must be open"}
        if not pull.get("isDraft"):
            return {"ok": True, "changed": False, "pull_request": {"number": pull.get("number"), "state": pull.get("state"), "draft": False, "html_url": pull.get("url")}}
        mutation = "mutation($id:ID!){markPullRequestReadyForReview(input:{pullRequestId:$id}){pullRequest{number state isDraft url}}}"
        with project_lock(project):
            data = github_graphql(project, mutation, {"id": pull["id"]}, "github_mark_pull_request_ready")
        updated = (data.get("markPullRequestReadyForReview") or {}).get("pullRequest") or {}
        return {
            "ok": bool(updated) and not bool(updated.get("isDraft")),
            "changed": True,
            "pull_request": {
                "number": updated.get("number"),
                "state": updated.get("state"),
                "draft": updated.get("isDraft"),
                "html_url": updated.get("url"),
            },
        }
    except Exception as error:
        audit("github_mark_pull_request_ready", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_update_pull_request(
    project: ProjectName,
    pull_number: int,
    title: str | None = None,
    body: str | None = None,
    state: Literal["open", "closed"] | None = None,
    base: str | None = None,
    confirmation: str = "",
) -> dict:
    """Update a pull request. For an authorized close, the agent supplies CLOSE PR #number; do not ask the user to repeat it."""
    try:
        number = require_positive_id(pull_number, "pull_number")
        payload: dict[str, Any] = {}
        if title is not None: payload["title"] = validate_title(title)
        if body is not None: payload["body"] = validate_body(body)
        if base is not None: payload["base"] = validate_ref(base, "base branch")
        if state is not None:
            if state == "closed" and confirmation.strip() != f"CLOSE PR #{number}":
                return {"ok": False, "error": f"Closing requires confirmation: CLOSE PR #{number}"}
            payload["state"] = state
        if not payload:
            return {"ok": False, "error": "No pull request updates were supplied"}
        with project_lock(project):
            result = github_write_json(project, f"/pulls/{number}", method="PATCH", body=payload, audit_action="github_update_pull_request")
        return {"ok": True, "status": result["status"], "pull_request": {**compact_pull(result["data"]), "body": result["data"].get("body")}}
    except Exception as error:
        audit("github_update_pull_request", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_comment_pull_request(project: ProjectName, pull_number: int, body: str) -> dict:
    """Add a non-duplicate general comment to a pull request."""
    try:
        number = require_positive_id(pull_number, "pull_number")
        clean_body = validate_body(body, 30_000)
        if not clean_body:
            return {"ok": False, "error": "Comment body cannot be empty"}
        pull = github_json(project, f"/pulls/{number}")
        if not pull.get("number"):
            return {"ok": False, "error": "Pull request was not found"}
        duplicate = duplicate_comment(project, number, clean_body)
        if duplicate: return duplicate
        with project_lock(project):
            result = github_write_json(project, f"/issues/{number}/comments", method="POST", body={"body": clean_body}, audit_action="github_comment_pull_request")
        item = result["data"]
        return {"ok": True, "status": result["status"], "comment": {"id": item.get("id"), "body": item.get("body"), "author": compact_user(item.get("user")), "html_url": item.get("html_url")}}
    except Exception as error:
        audit("github_comment_pull_request", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_comment_pull_request_line(
    project: ProjectName,
    pull_number: int,
    body: str,
    commit_id: str,
    path: str,
    line: int,
    side: Literal["LEFT", "RIGHT"] = "RIGHT",
) -> dict:
    """Add a review comment to one changed line in a pull request."""
    try:
        number = require_positive_id(pull_number, "pull_number")
        clean_body = validate_body(body, 30_000)
        if not clean_body: return {"ok": False, "error": "Comment body cannot be empty"}
        if not re.fullmatch(r"[0-9a-fA-F]{40}", commit_id): return {"ok": False, "error": "commit_id must be a full 40-character SHA"}
        clean_path = path.strip().replace("\\", "/")
        if not clean_path or clean_path.startswith("/") or ".." in clean_path.split("/") or "\x00" in clean_path or len(clean_path) > 500:
            return {"ok": False, "error": "Invalid review file path"}
        clean_line = require_positive_id(line, "line")
        existing_comments = github_json(project, f"/pulls/{number}/comments", query={"per_page": 100})
        for item in existing_comments:
            if (
                str(item.get("body", "")).strip() == clean_body
                and item.get("path") == clean_path
                and item.get("line") == clean_line
                and str(item.get("commit_id", "")).lower() == commit_id.lower()
            ):
                return {"ok": False, "error": "Identical line comment already exists", "existing_comment_id": item.get("id"), "html_url": item.get("html_url")}
        with project_lock(project):
            result = github_write_json(
                project, f"/pulls/{number}/comments", method="POST",
                body={"body": clean_body, "commit_id": commit_id.lower(), "path": clean_path, "line": clean_line, "side": side},
                audit_action="github_comment_pull_request_line",
            )
        item = result["data"]
        return {"ok": True, "status": result["status"], "comment": {"id": item.get("id"), "body": item.get("body"), "path": item.get("path"), "line": item.get("line"), "html_url": item.get("html_url")}}
    except Exception as error:
        audit("github_comment_pull_request_line", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_submit_pull_request_review(
    project: ProjectName,
    pull_number: int,
    event: Literal["COMMENT", "APPROVE", "REQUEST_CHANGES"],
    body: str,
    confirmation: str,
) -> dict:
    """Submit a PR review with the agent-supplied operation marker REVIEW PR #number."""
    try:
        number = require_positive_id(pull_number, "pull_number")
        if confirmation.strip() != f"REVIEW PR #{number}":
            return {"ok": False, "error": f"Review requires confirmation: REVIEW PR #{number}"}
        clean_body = validate_body(body, 30_000)
        if event == "REQUEST_CHANGES" and not clean_body:
            return {"ok": False, "error": "Request changes requires a review body"}
        with project_lock(project):
            result = github_write_json(project, f"/pulls/{number}/reviews", method="POST", body={"event": event, "body": clean_body}, audit_action="github_submit_review")
        item = result["data"]
        return {"ok": True, "status": result["status"], "review": {"id": item.get("id"), "state": item.get("state"), "body": item.get("body"), "html_url": item.get("html_url")}}
    except Exception as error:
        audit("github_submit_review", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_merge_pull_request(
    project: ProjectName,
    pull_number: int,
    merge_method: Literal["merge", "squash", "rebase"] = "squash",
    commit_title: str = "",
    commit_message: str = "",
    confirmation: str = "",
) -> dict:
    """Merge an explicitly requested PR; the agent supplies MERGE PR #number, not the user."""
    try:
        number = require_positive_id(pull_number, "pull_number")
        if confirmation.strip() != f"MERGE PR #{number}":
            return {"ok": False, "error": f"Merge requires confirmation: MERGE PR #{number}"}
        pull = github_json(project, f"/pulls/{number}")
        if pull.get("state") != "open" or pull.get("draft"):
            return {"ok": False, "error": "Pull request must be open and not draft"}
        if pull.get("mergeable") is False:
            return {"ok": False, "error": "Pull request is not mergeable"}
        payload: dict[str, Any] = {"merge_method": merge_method}
        if commit_title: payload["commit_title"] = validate_title(commit_title, "commit_title")
        if commit_message: payload["commit_message"] = validate_body(commit_message, 10_000)
        with project_lock(project):
            result = github_write_json(project, f"/pulls/{number}/merge", method="PUT", body=payload, audit_action="github_merge_pull_request")
        data = result["data"]
        return {"ok": bool(data.get("merged")), "status": result["status"], "merged": data.get("merged"), "message": data.get("message"), "sha": data.get("sha")}
    except Exception as error:
        audit("github_merge_pull_request", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_rerun_workflow(
    project: ProjectName,
    run_id: int,
    failed_jobs_only: bool = True,
    confirmation: str = "",
) -> dict:
    """Rerun failed jobs or a whole workflow with the agent-supplied operation marker RERUN RUN id."""
    try:
        run = require_positive_id(run_id, "run_id")
        if confirmation.strip() != f"RERUN RUN {run}":
            return {"ok": False, "error": f"Rerun requires confirmation: RERUN RUN {run}"}
        current = github_json(project, f"/actions/runs/{run}")
        if current.get("status") != "completed":
            return {"ok": False, "error": "Only completed workflow runs can be rerun"}
        suffix = f"/actions/runs/{run}/rerun-failed-jobs" if failed_jobs_only else f"/actions/runs/{run}/rerun"
        with project_lock(project):
            result = github_write_json(project, suffix, method="POST", body={}, audit_action="github_rerun_workflow")
        return {"ok": True, "status": result["status"], "run_id": run, "failed_jobs_only": failed_jobs_only}
    except Exception as error:
        audit("github_rerun_workflow", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_cancel_workflow(project: ProjectName, run_id: int, confirmation: str = "") -> dict:
    """Cancel a queued or running workflow with the agent-supplied operation marker CANCEL RUN id."""
    try:
        run = require_positive_id(run_id, "run_id")
        if confirmation.strip() != f"CANCEL RUN {run}":
            return {"ok": False, "error": f"Cancellation requires confirmation: CANCEL RUN {run}"}
        current = github_json(project, f"/actions/runs/{run}")
        if current.get("status") == "completed":
            return {"ok": False, "error": "Completed workflow runs cannot be cancelled"}
        with project_lock(project):
            result = github_write_json(project, f"/actions/runs/{run}/cancel", method="POST", body={}, audit_action="github_cancel_workflow")
        return {"ok": True, "status": result["status"], "run_id": run}
    except Exception as error:
        audit("github_cancel_workflow", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_dispatch_workflow(
    project: ProjectName,
    workflow: str,
    ref: str,
    inputs: dict[str, str] = {},
    confirmation: str = "",
) -> dict:
    """Dispatch an allowlisted workflow file with the agent-supplied operation marker DISPATCH workflow ON ref."""
    try:
        clean_workflow = workflow.strip()
        if not re.fullmatch(r"[A-Za-z0-9._\-]+\.(?:yml|yaml)", clean_workflow):
            return {"ok": False, "error": "workflow must be a simple .yml or .yaml filename"}
        clean_ref = validate_ref(ref, "workflow ref")
        if confirmation.strip() != f"DISPATCH {clean_workflow} ON {clean_ref}":
            return {"ok": False, "error": f"Dispatch requires confirmation: DISPATCH {clean_workflow} ON {clean_ref}"}
        if len(inputs) > 20:
            return {"ok": False, "error": "At most 20 workflow inputs are allowed"}
        clean_inputs: dict[str, str] = {}
        for key, value in inputs.items():
            text_value = str(value)
            if (
                not re.fullmatch(r"[A-Za-z0-9_\-]{1,100}", key)
                or len(text_value) > 1_000
                or "\x00" in text_value
                or redact_github_text(text_value) != text_value
                or _contains_secret(text_value)
            ):
                return {"ok": False, "error": "Invalid or sensitive workflow input"}
            clean_inputs[key] = text_value
        with project_lock(project):
            result = github_write_json(project, f"/actions/workflows/{clean_workflow}/dispatches", method="POST", body={"ref": clean_ref, "inputs": clean_inputs}, audit_action="github_dispatch_workflow")
        return {"ok": True, "status": result["status"], "workflow": clean_workflow, "ref": clean_ref}
    except Exception as error:
        audit("github_dispatch_workflow", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_create_release(
    project: ProjectName,
    tag_name: str,
    name: str,
    body: str = "",
    target_commitish: str = "",
    prerelease: bool = True,
    publish: bool = False,
    confirmation: str = "",
) -> dict:
    """Create a draft release by default. For an authorized publication, the agent supplies PUBLISH tag."""
    try:
        tag = validate_tag(tag_name)
        clean_name = validate_title(name, "release name")
        clean_body = validate_body(body, 100_000)
        target = validate_ref(target_commitish, "target_commitish") if target_commitish else PROJECTS[project]["branch"]
        releases = github_json(project, "/releases", query={"per_page": 100})
        for item in releases:
            if item.get("tag_name") == tag:
                return {"ok": False, "error": "Release with this tag already exists", "existing_release": compact_release(item)}
        if publish and confirmation.strip() != f"PUBLISH {tag}":
            return {"ok": False, "error": f"Publishing requires confirmation: PUBLISH {tag}"}
        payload = {"tag_name": tag, "name": clean_name, "body": clean_body, "target_commitish": target, "draft": not publish, "prerelease": bool(prerelease)}
        with project_lock(project):
            result = github_write_json(project, "/releases", method="POST", body=payload, audit_action="github_create_release")
        return {"ok": True, "status": result["status"], "release": {**compact_release(result["data"]), "body": result["data"].get("body")}}
    except Exception as error:
        audit("github_create_release", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_update_release(
    project: ProjectName,
    release_id: int,
    tag_name: str | None = None,
    name: str | None = None,
    body: str | None = None,
    target_commitish: str | None = None,
    prerelease: bool | None = None,
    publish: bool | None = None,
    confirmation: str = "",
) -> dict:
    """Update a release. For an authorized publication, the agent supplies PUBLISH RELEASE id."""
    try:
        release = require_positive_id(release_id, "release_id")
        current = github_json(project, f"/releases/{release}")
        payload: dict[str, Any] = {}
        if tag_name is not None:
            if not current.get("draft"):
                return {"ok": False, "error": "Only draft release tags can be changed"}
            payload["tag_name"] = validate_tag(tag_name)
        if name is not None: payload["name"] = validate_title(name, "release name")
        if body is not None: payload["body"] = validate_body(body, 100_000)
        if target_commitish is not None:
            if not current.get("draft"):
                return {"ok": False, "error": "Only draft releases can be retargeted"}
            payload["target_commitish"] = validate_ref(target_commitish, "target_commitish")
        if prerelease is not None: payload["prerelease"] = bool(prerelease)
        if publish is not None:
            if publish and current.get("draft") and confirmation.strip() != f"PUBLISH RELEASE {release}":
                return {"ok": False, "error": f"Publishing requires confirmation: PUBLISH RELEASE {release}"}
            payload["draft"] = not publish
        if not payload:
            return {"ok": False, "error": "No release updates were supplied"}
        with project_lock(project):
            result = github_write_json(project, f"/releases/{release}", method="PATCH", body=payload, audit_action="github_update_release")
        return {"ok": True, "status": result["status"], "release": {**compact_release(result["data"]), "body": result["data"].get("body")}}
    except Exception as error:
        audit("github_update_release", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_deployments(project: ProjectName, ref: str = "", environment: str = "", limit: int = 20, page: int = 1) -> dict:
    """List deployments with optional ref and environment filters."""
    try:
        clean_ref = validate_ref(ref, "deployment ref") if ref else ""
        clean_environment = validate_environment_name(environment) if environment else ""
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        items = github_json(project, "/deployments", query={"ref": clean_ref, "environment": clean_environment, "per_page": safe_limit, "page": safe_page})
        deployments = [
            {
                "id": item.get("id"), "sha": item.get("sha"), "ref": item.get("ref"),
                "task": item.get("task"), "environment": item.get("environment"),
                "description": item.get("description"), "transient_environment": item.get("transient_environment"),
                "production_environment": item.get("production_environment"), "created_at": item.get("created_at"),
            }
            for item in items[:safe_limit]
        ]
        return {"ok": True, "count": len(deployments), "page": safe_page, "truncated": len(items) == safe_limit, "next_page": safe_page + 1 if len(items) == safe_limit else None, "deployments": deployments}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_deployment(project: ProjectName, deployment_id: int) -> dict:
    """Read one deployment and up to 100 recent statuses."""
    try:
        deployment = require_positive_id(deployment_id, "deployment_id")
        item = github_json(project, f"/deployments/{deployment}")
        statuses = github_json(project, f"/deployments/{deployment}/statuses", query={"per_page": 100})
        compact_statuses = [
            {
                "id": status.get("id"), "state": status.get("state"), "description": status.get("description"),
                "environment": status.get("environment"), "log_url": status.get("log_url"),
                "environment_url": status.get("environment_url"), "created_at": status.get("created_at"),
            }
            for status in statuses[:100]
        ]
        return {
            "ok": True,
            "deployment": {
                "id": item.get("id"), "sha": item.get("sha"), "ref": item.get("ref"),
                "task": item.get("task"), "environment": item.get("environment"),
                "description": item.get("description"), "transient_environment": item.get("transient_environment"),
                "production_environment": item.get("production_environment"), "created_at": item.get("created_at"),
            },
            "statuses": compact_statuses,
        }
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_create_deployment(project: ProjectName, ref: str, environment: str = "production", task: str = "deploy", description: str = "", transient_environment: bool = False, production_environment: bool = False, confirmation: str = "") -> dict:
    """Create a deployment with the agent-supplied operation marker DEPLOY ref TO environment."""
    try:
        clean_ref = validate_ref(ref, "deployment ref")
        clean_environment = validate_environment_name(environment)
        clean_task = validate_ref(task, "deployment task")
        clean_description = validate_body(description, 140)
        if confirmation.strip() != f"DEPLOY {clean_ref} TO {clean_environment}":
            return {"ok": False, "error": f"Deployment requires confirmation: DEPLOY {clean_ref} TO {clean_environment}"}
        payload = {
            "ref": clean_ref, "environment": clean_environment, "task": clean_task,
            "description": clean_description, "auto_merge": False, "transient_environment": bool(transient_environment),
            "production_environment": bool(production_environment),
        }
        with project_lock(project):
            result = github_write_json(project, "/deployments", method="POST", body=payload, audit_action="github_create_deployment")
        item = result["data"]
        return {"ok": True, "status": result["status"], "deployment": {"id": item.get("id"), "sha": item.get("sha"), "ref": item.get("ref"), "environment": item.get("environment"), "task": item.get("task"), "created_at": item.get("created_at")}}
    except Exception as error:
        audit("github_create_deployment", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_create_deployment_status(project: ProjectName, deployment_id: int, state: Literal["error", "failure", "inactive", "in_progress", "queued", "pending", "success"], description: str = "", environment: str = "", log_url: str = "", environment_url: str = "", auto_inactive: bool = True, confirmation: str = "") -> dict:
    """Create a deployment status with the agent-supplied operation marker SET DEPLOYMENT id state."""
    try:
        deployment = require_positive_id(deployment_id, "deployment_id")
        if confirmation.strip() != f"SET DEPLOYMENT {deployment} {state}":
            return {"ok": False, "error": f"Status update requires confirmation: SET DEPLOYMENT {deployment} {state}"}
        payload: dict[str, Any] = {"state": state, "auto_inactive": bool(auto_inactive)}
        if description: payload["description"] = validate_body(description, 140)
        if environment: payload["environment"] = validate_environment_name(environment)
        if log_url: payload["log_url"] = validate_external_url(log_url, "log_url")
        if environment_url: payload["environment_url"] = validate_external_url(environment_url, "environment_url")
        with project_lock(project):
            result = github_write_json(project, f"/deployments/{deployment}/statuses", method="POST", body=payload, audit_action="github_create_deployment_status")
        item = result["data"]
        return {"ok": True, "status": result["status"], "deployment_status": {"id": item.get("id"), "state": item.get("state"), "description": item.get("description"), "environment": item.get("environment"), "log_url": item.get("log_url"), "environment_url": item.get("environment_url"), "created_at": item.get("created_at")}}
    except Exception as error:
        audit("github_create_deployment_status", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_environments(project: ProjectName, limit: int = 20, page: int = 1) -> dict:
    """List repository deployment environments."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        data = github_json(project, "/environments", query={"per_page": safe_limit, "page": safe_page})
        environments = [
            {"id": item.get("id"), "name": item.get("name"), "url": item.get("html_url"), "protection_rules": item.get("protection_rules"), "deployment_branch_policy": item.get("deployment_branch_policy")}
            for item in data.get("environments", [])[:safe_limit]
        ]
        return {"ok": True, "total_count": data.get("total_count"), "count": len(environments), "page": safe_page, "truncated": len(environments) == safe_limit, "next_page": safe_page + 1 if len(environments) == safe_limit else None, "environments": environments}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_environment(project: ProjectName, environment: str) -> dict:
    """Read one deployment environment and its protection settings."""
    try:
        name = validate_environment_name(environment)
        item = github_json(project, "/environments/" + quote_path_value(name))
        return {"ok": True, "environment": {"id": item.get("id"), "name": item.get("name"), "url": item.get("html_url"), "protection_rules": item.get("protection_rules"), "deployment_branch_policy": item.get("deployment_branch_policy")}}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_upsert_environment(project: ProjectName, environment: str, wait_timer: int = 0, prevent_self_review: bool = False, reviewer_user_ids: list[int] = [], reviewer_team_ids: list[int] = [], branch_policy: Literal["all", "protected", "custom"] = "all", confirmation: str = "") -> dict:
    """Create or update an environment with the agent-supplied operation marker CONFIGURE ENVIRONMENT name."""
    try:
        name = validate_environment_name(environment)
        if not isinstance(wait_timer, int) or isinstance(wait_timer, bool) or not 0 <= wait_timer <= 43_200:
            return {"ok": False, "error": "wait_timer must be between 0 and 43200 minutes"}
        if len(reviewer_user_ids) + len(reviewer_team_ids) > 6:
            return {"ok": False, "error": "At most six reviewers are allowed"}
        if confirmation.strip() != f"CONFIGURE ENVIRONMENT {name}":
            return {"ok": False, "error": f"Environment update requires confirmation: CONFIGURE ENVIRONMENT {name}"}
        reviewers = [{"type": "User", "id": require_positive_id(value, "reviewer user id")} for value in reviewer_user_ids]
        reviewers.extend({"type": "Team", "id": require_positive_id(value, "reviewer team id")} for value in reviewer_team_ids)
        policy: dict[str, bool] | None = None
        if branch_policy == "protected":
            policy = {"protected_branches": True, "custom_branch_policies": False}
        elif branch_policy == "custom":
            policy = {"protected_branches": False, "custom_branch_policies": True}
        payload = {
            "wait_timer": wait_timer, "prevent_self_review": bool(prevent_self_review),
            "reviewers": reviewers or None, "deployment_branch_policy": policy,
        }
        with project_lock(project):
            result = github_write_json(project, "/environments/" + quote_path_value(name), method="PUT", body=payload, audit_action="github_upsert_environment")
        item = result["data"]
        return {"ok": True, "status": result["status"], "environment": {"id": item.get("id"), "name": item.get("name"), "url": item.get("html_url"), "protection_rules": item.get("protection_rules"), "deployment_branch_policy": item.get("deployment_branch_policy")}}
    except Exception as error:
        audit("github_upsert_environment", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_actions_variables(project: ProjectName, scope: Literal["repository", "environment"] = "repository", environment: str = "", limit: int = 30, page: int = 1) -> dict:
    """List repository or environment Actions variables without returning values."""
    try:
        if scope not in {"repository", "environment"}:
            return {"ok": False, "error": "Invalid variable scope"}
        clean_environment = validate_environment_name(environment) if scope == "environment" else ""
        safe_limit = max(1, min(limit, 30)); safe_page = max(1, min(page, 1000))
        suffix = "/actions/variables"
        if scope == "environment":
            suffix = "/environments/" + quote_path_value(clean_environment) + "/variables"
        data = github_json(project, suffix, query={"per_page": safe_limit, "page": safe_page})
        variables = [
            {"name": item.get("name"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at")}
            for item in data.get("variables", [])[:safe_limit]
        ]
        return {"ok": True, "scope": scope, "environment": clean_environment or None, "total_count": data.get("total_count"), "count": len(variables), "page": safe_page, "truncated": len(variables) == safe_limit, "next_page": safe_page + 1 if len(variables) == safe_limit else None, "values_redacted": True, "variables": variables}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_upsert_actions_variable(project: ProjectName, name: str, value: str, scope: Literal["repository", "environment"] = "repository", environment: str = "", confirmation: str = "") -> dict:
    """Create or update a non-secret Actions variable with the agent-supplied operation marker."""
    try:
        if scope not in {"repository", "environment"}:
            return {"ok": False, "error": "Invalid variable scope"}
        clean_name = validate_variable_name(name)
        clean_value = validate_body(value, 10_000)
        clean_environment = validate_environment_name(environment) if scope == "environment" else ""
        suffix = "/actions/variables"
        if scope == "environment":
            suffix = "/environments/" + quote_path_value(clean_environment) + "/variables"
        item_suffix = suffix + "/" + quote_path_value(clean_name)
        exists = False
        try:
            github_json(project, item_suffix)
            exists = True
        except Exception as lookup_error:
            if "HTTP 404" not in str(lookup_error):
                raise
        action = "UPDATE" if exists else "CREATE"
        target = "repository" if scope == "repository" else f"environment {clean_environment}"
        required = f"{action} VARIABLE {clean_name} IN {target}"
        if confirmation.strip() != required:
            return {"ok": False, "error": f"Variable write requires confirmation: {required}"}
        method: Literal["POST", "PATCH", "PUT"] = "PATCH" if exists else "POST"
        path = item_suffix if exists else suffix
        body = {"name": clean_name, "value": clean_value}
        with project_lock(project):
            result = github_write_json(project, path, method=method, body=body, audit_action="github_upsert_actions_variable")
        return {"ok": True, "status": result["status"], "action": action.lower(), "scope": scope, "environment": clean_environment or None, "name": clean_name, "value_redacted": True}
    except Exception as error:
        audit("github_upsert_actions_variable", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_pages(project: ProjectName, limit: int = 20, page: int = 1) -> dict:
    """Read GitHub Pages configuration and recent builds."""
    try:
        site = github_json(project, "/pages")
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        items = github_json(project, "/pages/builds", query={"per_page": safe_limit, "page": safe_page})
        builds = [
            {"id": item.get("id"), "status": item.get("status"), "error": item.get("error"), "commit": item.get("commit"), "duration": item.get("duration"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at")}
            for item in items[:safe_limit]
        ]
        return {"ok": True, "configured": True, "site": {"url": site.get("html_url"), "status": site.get("status"), "cname": site.get("cname"), "https_enforced": site.get("https_enforced"), "build_type": site.get("build_type"), "source": site.get("source")}, "builds": builds, "page": safe_page, "truncated": len(items) == safe_limit, "next_page": safe_page + 1 if len(items) == safe_limit else None}
    except Exception as error:
        if "HTTP 404" in str(error):
            return {"ok": True, "configured": False, "site": None, "builds": []}
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_configure_pages(project: ProjectName, operation: Literal["create", "update"], build_type: Literal["legacy", "workflow"], branch: str = "", source_path: Literal["/", "/docs"] = "/", https_enforced: bool | None = None, confirmation: str = "") -> dict:
    """Create or update GitHub Pages with the agent-supplied operation marker."""
    try:
        if operation not in {"create", "update"} or build_type not in {"legacy", "workflow"}:
            return {"ok": False, "error": "Invalid Pages operation or build type"}
        clean_branch = validate_ref(branch, "Pages branch") if branch else ""
        if source_path not in {"/", "/docs"}:
            return {"ok": False, "error": "Pages source path must be / or /docs"}
        payload: dict[str, Any] = {"build_type": build_type}
        if build_type == "legacy":
            if not clean_branch:
                return {"ok": False, "error": "Legacy Pages requires a source branch"}
            payload["source"] = {"branch": clean_branch, "path": source_path}
        elif clean_branch:
            payload["source"] = {"branch": clean_branch, "path": source_path}
        if https_enforced is not None:
            payload["https_enforced"] = bool(https_enforced)
        required = f"CONFIGURE PAGES {operation} {build_type}"
        if confirmation.strip() != required:
            return {"ok": False, "error": f"Pages configuration requires confirmation: {required}"}
        method: Literal["POST", "PATCH", "PUT"] = "POST" if operation == "create" else "PUT"
        with project_lock(project):
            result = github_write_json(project, "/pages", method=method, body=payload, audit_action="github_configure_pages")
        site = github_json(project, "/pages")
        return {"ok": True, "status": result["status"], "operation": operation, "site": {"url": site.get("html_url"), "status": site.get("status"), "https_enforced": site.get("https_enforced"), "build_type": site.get("build_type"), "source": site.get("source")}}
    except Exception as error:
        audit("github_configure_pages", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_request_pages_build(project: ProjectName, confirmation: str = "") -> dict:
    """Request a Pages build with the agent-supplied operation marker BUILD PAGES."""
    try:
        if confirmation.strip() != "BUILD PAGES":
            return {"ok": False, "error": "Pages build requires confirmation: BUILD PAGES"}
        with project_lock(project):
            result = github_write_json(project, "/pages/builds", method="POST", body={}, audit_action="github_request_pages_build")
        return {"ok": True, "status": result["status"], "build": {"url": result["data"].get("url"), "status": result["data"].get("status")}}
    except Exception as error:
        audit("github_request_pages_build", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_workflows(project: ProjectName, limit: int = 50, page: int = 1) -> dict:
    """List repository workflow definitions and states."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        data = github_json(project, "/actions/workflows", query={"per_page": safe_limit, "page": safe_page})
        workflows = [
            {"id": item.get("id"), "name": item.get("name"), "path": item.get("path"), "state": item.get("state"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "html_url": item.get("html_url")}
            for item in data.get("workflows", [])[:safe_limit]
        ]
        return {"ok": True, "total_count": data.get("total_count"), "count": len(workflows), "page": safe_page, "truncated": len(workflows) == safe_limit, "next_page": safe_page + 1 if len(workflows) == safe_limit else None, "workflows": workflows}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_workflow(project: ProjectName, workflow: str) -> dict:
    """Read one workflow by numeric ID or simple workflow filename."""
    try:
        clean_workflow = str(workflow).strip()
        if not re.fullmatch(r"(?:[1-9][0-9]{0,18}|[A-Za-z0-9._\-]+\.(?:yml|yaml))", clean_workflow):
            return {"ok": False, "error": "workflow must be a numeric ID or simple .yml/.yaml filename"}
        item = github_json(project, "/actions/workflows/" + clean_workflow)
        return {"ok": True, "workflow": {"id": item.get("id"), "name": item.get("name"), "path": item.get("path"), "state": item.get("state"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "html_url": item.get("html_url"), "badge_url": item.get("badge_url")}}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_set_workflow_state(project: ProjectName, workflow: str, action: Literal["enable", "disable"], confirmation: str = "") -> dict:
    """Enable or disable a workflow with the agent-supplied operation marker."""
    try:
        clean_workflow = str(workflow).strip()
        if not re.fullmatch(r"(?:[1-9][0-9]{0,18}|[A-Za-z0-9._\-]+\.(?:yml|yaml))", clean_workflow):
            return {"ok": False, "error": "workflow must be a numeric ID or simple .yml/.yaml filename"}
        if action not in {"enable", "disable"}:
            return {"ok": False, "error": "action must be enable or disable"}
        required = f"{action.upper()} WORKFLOW {clean_workflow}"
        if confirmation.strip() != required:
            return {"ok": False, "error": f"Workflow state change requires confirmation: {required}"}
        with project_lock(project):
            result = github_write_json(project, f"/actions/workflows/{clean_workflow}/{action}", method="PUT", body={}, audit_action="github_set_workflow_state")
        return {"ok": True, "status": result["status"], "workflow": clean_workflow, "action": action}
    except Exception as error:
        audit("github_set_workflow_state", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_commit_checks(project: ProjectName, ref: str, limit: int = 50, page: int = 1) -> dict:
    """List check runs for a commit SHA or ref."""
    try:
        clean_ref = validate_ref(ref, "check ref")
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        data = github_json(project, f"/commits/{clean_ref}/check-runs", query={"per_page": safe_limit, "page": safe_page})
        runs = [
            {"id": item.get("id"), "name": item.get("name"), "head_sha": item.get("head_sha"), "status": item.get("status"), "conclusion": item.get("conclusion"), "started_at": item.get("started_at"), "completed_at": item.get("completed_at"), "details_url": item.get("details_url"), "html_url": item.get("html_url")}
            for item in data.get("check_runs", [])[:safe_limit]
        ]
        return {"ok": True, "total_count": data.get("total_count"), "count": len(runs), "page": safe_page, "truncated": len(runs) == safe_limit, "next_page": safe_page + 1 if len(runs) == safe_limit else None, "check_runs": runs}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_check_run(project: ProjectName, check_run_id: int) -> dict:
    """Read one check run including bounded output."""
    try:
        check = require_positive_id(check_run_id, "check_run_id")
        item = github_json(project, f"/check-runs/{check}")
        return {"ok": True, "check_run": {"id": item.get("id"), "name": item.get("name"), "head_sha": item.get("head_sha"), "status": item.get("status"), "conclusion": item.get("conclusion"), "started_at": item.get("started_at"), "completed_at": item.get("completed_at"), "details_url": item.get("details_url"), "external_id": item.get("external_id"), "output": item.get("output"), "html_url": item.get("html_url")}}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_create_check_run(project: ProjectName, name: str, head_sha: str, status: Literal["queued", "in_progress", "completed"] = "queued", conclusion: Literal["action_required", "cancelled", "failure", "neutral", "success", "skipped", "stale", "timed_out"] | None = None, details_url: str = "", external_id: str = "", title: str = "", summary: str = "", text: str = "", confirmation: str = "") -> dict:
    """Create a check run with the agent-supplied operation marker."""
    try:
        clean_name = validate_title(name, "check name")
        clean_sha = head_sha.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{40}", clean_sha):
            return {"ok": False, "error": "head_sha must be a full 40-character commit SHA"}
        if (status == "completed") != (conclusion is not None):
            return {"ok": False, "error": "Completed checks require a conclusion; other states forbid it"}
        required = f"CREATE CHECK {clean_name} ON {clean_sha}"
        if confirmation.strip() != required:
            return {"ok": False, "error": f"Check creation requires confirmation: {required}"}
        payload: dict[str, Any] = {"name": clean_name, "head_sha": clean_sha, "status": status}
        if details_url: payload["details_url"] = validate_external_url(details_url, "details_url")
        if external_id: payload["external_id"] = validate_title(external_id, "external_id")
        if conclusion: payload["conclusion"] = conclusion
        if title or summary or text:
            if not title or not summary:
                return {"ok": False, "error": "Check output requires both title and summary"}
            payload["output"] = {"title": validate_title(title, "output title"), "summary": validate_body(summary, 65_535), "text": validate_body(text, 65_535)}
        with project_lock(project):
            result = github_write_json(project, "/check-runs", method="POST", body=payload, audit_action="github_create_check_run")
        item = result["data"]
        return {"ok": True, "status": result["status"], "check_run": {"id": item.get("id"), "name": item.get("name"), "head_sha": item.get("head_sha"), "status": item.get("status"), "conclusion": item.get("conclusion"), "html_url": item.get("html_url")}}
    except Exception as error:
        audit("github_create_check_run", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_update_check_run(project: ProjectName, check_run_id: int, status: Literal["queued", "in_progress", "completed"], conclusion: Literal["action_required", "cancelled", "failure", "neutral", "success", "skipped", "stale", "timed_out"] | None = None, details_url: str = "", title: str = "", summary: str = "", text: str = "", confirmation: str = "") -> dict:
    """Update a check run with the agent-supplied operation marker."""
    try:
        check = require_positive_id(check_run_id, "check_run_id")
        if status not in {"queued", "in_progress", "completed"}:
            return {"ok": False, "error": "Invalid check status"}
        if status == "completed" and conclusion is None:
            return {"ok": False, "error": "Completed checks require a conclusion"}
        if status != "completed" and conclusion is not None:
            return {"ok": False, "error": "Only completed checks accept a conclusion"}
        required = f"UPDATE CHECK {check} TO {status}"
        if confirmation.strip() != required:
            return {"ok": False, "error": f"Check update requires confirmation: {required}"}
        payload: dict[str, Any] = {"status": status}
        if conclusion: payload["conclusion"] = conclusion
        if details_url: payload["details_url"] = validate_external_url(details_url, "details_url")
        if title or summary or text:
            if not title or not summary:
                return {"ok": False, "error": "Check output requires both title and summary"}
            payload["output"] = {"title": validate_title(title, "output title"), "summary": validate_body(summary, 65_535), "text": validate_body(text, 65_535)}
        with project_lock(project):
            result = github_write_json(project, f"/check-runs/{check}", method="PATCH", body=payload, audit_action="github_update_check_run")
        item = result["data"]
        return {"ok": True, "status": result["status"], "check_run": {"id": item.get("id"), "name": item.get("name"), "head_sha": item.get("head_sha"), "status": item.get("status"), "conclusion": item.get("conclusion"), "html_url": item.get("html_url")}}
    except Exception as error:
        audit("github_update_check_run", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_commit_statuses(project: ProjectName, ref: str, limit: int = 50, page: int = 1) -> dict:
    """List commit statuses for a SHA or ref."""
    try:
        clean_ref = validate_ref(ref, "status ref")
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        items = github_json(project, f"/commits/{clean_ref}/statuses", query={"per_page": safe_limit, "page": safe_page})
        statuses = [
            {"id": item.get("id"), "sha": item.get("sha"), "state": item.get("state"), "context": item.get("context"), "description": item.get("description"), "target_url": item.get("target_url"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at")}
            for item in items[:safe_limit]
        ]
        return {"ok": True, "count": len(statuses), "page": safe_page, "truncated": len(statuses) == safe_limit, "next_page": safe_page + 1 if len(statuses) == safe_limit else None, "statuses": statuses}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_create_commit_status(project: ProjectName, sha: str, state: Literal["error", "failure", "pending", "success"], context: str = "default", description: str = "", target_url: str = "", confirmation: str = "") -> dict:
    """Create a commit status with the agent-supplied operation marker."""
    try:
        clean_sha = sha.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{40}", clean_sha):
            return {"ok": False, "error": "sha must be a full 40-character commit SHA"}
        clean_context = validate_title(context, "status context")
        if len(clean_context) > 100:
            return {"ok": False, "error": "status context must be at most 100 characters"}
        clean_description = validate_body(description, 140)
        payload: dict[str, Any] = {"state": state, "context": clean_context, "description": clean_description}
        if target_url: payload["target_url"] = validate_external_url(target_url, "target_url")
        required = f"SET STATUS {clean_context} {state} ON {clean_sha}"
        if confirmation.strip() != required:
            return {"ok": False, "error": f"Commit status requires confirmation: {required}"}
        with project_lock(project):
            result = github_write_json(project, f"/statuses/{clean_sha}", method="POST", body=payload, audit_action="github_create_commit_status")
        item = result["data"]
        return {"ok": True, "status": result["status"], "commit_status": {"id": item.get("id"), "sha": item.get("sha"), "state": item.get("state"), "context": item.get("context"), "description": item.get("description"), "target_url": item.get("target_url"), "created_at": item.get("created_at")}}
    except Exception as error:
        audit("github_create_commit_status", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_repository_artifacts(project: ProjectName, name: str = "", limit: int = 50, page: int = 1) -> dict:
    """List Actions artifacts across a repository."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        data = github_json(project, "/actions/artifacts", query={"name": validate_title(name, "artifact name") if name else "", "per_page": safe_limit, "page": safe_page})
        artifacts = [
            {"id": item.get("id"), "name": item.get("name"), "size_in_bytes": item.get("size_in_bytes"), "expired": item.get("expired"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "expires_at": item.get("expires_at"), "archive_download_url": item.get("archive_download_url"), "workflow_run": item.get("workflow_run")}
            for item in data.get("artifacts", [])[:safe_limit]
        ]
        return {"ok": True, "total_count": data.get("total_count"), "count": len(artifacts), "page": safe_page, "truncated": len(artifacts) == safe_limit, "next_page": safe_page + 1 if len(artifacts) == safe_limit else None, "artifacts": artifacts}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_artifact(project: ProjectName, artifact_id: int) -> dict:
    """Read one Actions artifact and its short-lived archive endpoint metadata."""
    try:
        artifact = require_positive_id(artifact_id, "artifact_id")
        item = github_json(project, f"/actions/artifacts/{artifact}")
        return {"ok": True, "artifact": {"id": item.get("id"), "name": item.get("name"), "size_in_bytes": item.get("size_in_bytes"), "expired": item.get("expired"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "expires_at": item.get("expires_at"), "archive_download_url": item.get("archive_download_url"), "workflow_run": item.get("workflow_run")}}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_secret_scanning_alerts(project: ProjectName, state: Literal["open", "resolved", "all"] = "open", limit: int = 50, page: int = 1) -> dict:
    """List secret scanning alerts without returning detected secret values."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        query = {"per_page": safe_limit, "page": safe_page, "state": "" if state == "all" else state}
        items = github_json(project, "/secret-scanning/alerts", query=query)
        alerts = [
            {"number": item.get("number"), "state": item.get("state"), "resolution": item.get("resolution"), "secret_type": item.get("secret_type"), "secret_type_display_name": item.get("secret_type_display_name"), "validity": item.get("validity"), "publicly_leaked": item.get("publicly_leaked"), "push_protection_bypassed": item.get("push_protection_bypassed"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "resolved_at": item.get("resolved_at"), "html_url": item.get("html_url")}
            for item in items[:safe_limit]
        ]
        return {"ok": True, "count": len(alerts), "page": safe_page, "truncated": len(alerts) == safe_limit, "next_page": safe_page + 1 if len(alerts) == safe_limit else None, "secrets_redacted": True, "alerts": alerts}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_secret_scanning_alert(project: ProjectName, alert_number: int) -> dict:
    """Read one secret scanning alert without returning the secret value."""
    try:
        number = require_positive_id(alert_number, "alert_number")
        item = github_json(project, f"/secret-scanning/alerts/{number}")
        alert = {"number": item.get("number"), "state": item.get("state"), "resolution": item.get("resolution"), "resolution_comment": item.get("resolution_comment"), "secret_type": item.get("secret_type"), "secret_type_display_name": item.get("secret_type_display_name"), "validity": item.get("validity"), "publicly_leaked": item.get("publicly_leaked"), "push_protection_bypassed": item.get("push_protection_bypassed"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "resolved_at": item.get("resolved_at"), "html_url": item.get("html_url")}
        return {"ok": True, "secrets_redacted": True, "alert": alert}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_secret_scanning_locations(project: ProjectName, alert_number: int, limit: int = 50, page: int = 1) -> dict:
    """List bounded locations for one secret scanning alert."""
    try:
        number = require_positive_id(alert_number, "alert_number")
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        items = github_json(project, f"/secret-scanning/alerts/{number}/locations", query={"per_page": safe_limit, "page": safe_page})
        locations = [{"type": item.get("type"), "details": item.get("details")} for item in items[:safe_limit]]
        return {"ok": True, "alert_number": number, "count": len(locations), "page": safe_page, "truncated": len(locations) == safe_limit, "next_page": safe_page + 1 if len(locations) == safe_limit else None, "locations": locations}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_update_secret_scanning_alert(project: ProjectName, alert_number: int, state: Literal["open", "resolved"], resolution: Literal["false_positive", "wont_fix", "revoked", "used_in_tests"] | None = None, resolution_comment: str = "", confirmation: str = "") -> dict:
    """Resolve or reopen a secret scanning alert with the agent-supplied operation marker."""
    try:
        number = require_positive_id(alert_number, "alert_number")
        if state == "resolved" and resolution is None:
            return {"ok": False, "error": "Resolving a secret alert requires a resolution"}
        if state == "open" and (resolution is not None or resolution_comment):
            return {"ok": False, "error": "Reopening a secret alert forbids resolution fields"}
        required = f"UPDATE SECRET ALERT {number} TO {state}"
        if confirmation.strip() != required:
            return {"ok": False, "error": f"Secret alert update requires confirmation: {required}"}
        payload: dict[str, Any] = {"state": state}
        if resolution is not None: payload["resolution"] = resolution
        if resolution_comment: payload["resolution_comment"] = validate_body(resolution_comment, 10_000)
        with project_lock(project):
            result = github_write_json(project, f"/secret-scanning/alerts/{number}", method="PATCH", body=payload, audit_action="github_update_secret_scanning_alert")
        item = result["data"]
        return {"ok": True, "status": result["status"], "secrets_redacted": True, "alert": {"number": item.get("number"), "state": item.get("state"), "resolution": item.get("resolution"), "resolved_at": item.get("resolved_at"), "updated_at": item.get("updated_at"), "html_url": item.get("html_url")}}
    except Exception as error:
        audit("github_update_secret_scanning_alert", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_code_scanning_alerts(project: ProjectName, state: Literal["open", "dismissed", "fixed", "all"] = "open", severity: Literal["critical", "high", "medium", "low", "warning", "note", "error", "all"] = "all", limit: int = 50, page: int = 1) -> dict:
    """List code scanning alerts with bounded security metadata."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        query = {"per_page": safe_limit, "page": safe_page, "state": "" if state == "all" else state, "severity": "" if severity == "all" else severity}
        items = github_json(project, "/code-scanning/alerts", query=query)
        alerts = [
            {"number": item.get("number"), "state": item.get("state"), "dismissed_reason": item.get("dismissed_reason"), "rule": item.get("rule"), "tool": item.get("tool"), "most_recent_instance": item.get("most_recent_instance"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "dismissed_at": item.get("dismissed_at"), "fixed_at": item.get("fixed_at"), "html_url": item.get("html_url")}
            for item in items[:safe_limit]
        ]
        return {"ok": True, "count": len(alerts), "page": safe_page, "truncated": len(alerts) == safe_limit, "next_page": safe_page + 1 if len(alerts) == safe_limit else None, "alerts": alerts}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_code_scanning_alert(project: ProjectName, alert_number: int) -> dict:
    """Read one code scanning alert."""
    try:
        number = require_positive_id(alert_number, "alert_number")
        item = github_json(project, f"/code-scanning/alerts/{number}")
        return {"ok": True, "alert": {"number": item.get("number"), "state": item.get("state"), "dismissed_reason": item.get("dismissed_reason"), "dismissed_comment": item.get("dismissed_comment"), "rule": item.get("rule"), "tool": item.get("tool"), "most_recent_instance": item.get("most_recent_instance"), "instances_url": item.get("instances_url"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "dismissed_at": item.get("dismissed_at"), "fixed_at": item.get("fixed_at"), "html_url": item.get("html_url")}}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_update_code_scanning_alert(project: ProjectName, alert_number: int, state: Literal["open", "dismissed"], dismissed_reason: Literal["false positive", "won't fix", "used in tests"] | None = None, dismissed_comment: str = "", confirmation: str = "") -> dict:
    """Dismiss or reopen a code scanning alert with the agent-supplied operation marker."""
    try:
        number = require_positive_id(alert_number, "alert_number")
        if state == "dismissed" and dismissed_reason is None:
            return {"ok": False, "error": "Dismissing a code scanning alert requires dismissed_reason"}
        if state == "open" and (dismissed_reason is not None or dismissed_comment):
            return {"ok": False, "error": "Reopening a code scanning alert forbids dismissal fields"}
        required = f"UPDATE CODE ALERT {number} TO {state}"
        if confirmation.strip() != required:
            return {"ok": False, "error": f"Code alert update requires confirmation: {required}"}
        payload: dict[str, Any] = {"state": state}
        if dismissed_reason is not None: payload["dismissed_reason"] = dismissed_reason
        if dismissed_comment: payload["dismissed_comment"] = validate_body(dismissed_comment, 10_000)
        with project_lock(project):
            result = github_write_json(project, f"/code-scanning/alerts/{number}", method="PATCH", body=payload, audit_action="github_update_code_scanning_alert")
        item = result["data"]
        return {"ok": True, "status": result["status"], "alert": {"number": item.get("number"), "state": item.get("state"), "dismissed_reason": item.get("dismissed_reason"), "dismissed_at": item.get("dismissed_at"), "updated_at": item.get("updated_at"), "html_url": item.get("html_url")}}
    except Exception as error:
        audit("github_update_code_scanning_alert", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_dependabot_alerts(project: ProjectName, state: Literal["open", "dismissed", "fixed", "auto_dismissed", "all"] = "open", severity: Literal["low", "medium", "high", "critical", "all"] = "all", limit: int = 50, page: int = 1) -> dict:
    """List repository Dependabot alerts."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        query = {"per_page": safe_limit, "page": safe_page, "state": "" if state == "all" else state, "severity": "" if severity == "all" else severity}
        items = github_json(project, "/dependabot/alerts", query=query)
        alerts = [
            {"number": item.get("number"), "state": item.get("state"), "dependency": item.get("dependency"), "security_advisory": item.get("security_advisory"), "security_vulnerability": item.get("security_vulnerability"), "dismissed_reason": item.get("dismissed_reason"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "fixed_at": item.get("fixed_at"), "html_url": item.get("html_url")}
            for item in items[:safe_limit]
        ]
        return {"ok": True, "count": len(alerts), "page": safe_page, "truncated": len(alerts) == safe_limit, "next_page": safe_page + 1 if len(alerts) == safe_limit else None, "alerts": alerts}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_dependabot_alert(project: ProjectName, alert_number: int) -> dict:
    """Read one Dependabot alert."""
    try:
        number = require_positive_id(alert_number, "alert_number")
        item = github_json(project, f"/dependabot/alerts/{number}")
        return {"ok": True, "alert": {"number": item.get("number"), "state": item.get("state"), "dependency": item.get("dependency"), "security_advisory": item.get("security_advisory"), "security_vulnerability": item.get("security_vulnerability"), "dismissed_reason": item.get("dismissed_reason"), "dismissed_comment": item.get("dismissed_comment"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "fixed_at": item.get("fixed_at"), "html_url": item.get("html_url")}}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_code_quality_findings(project: ProjectName, ref: str = "", limit: int = 50, page: int = 1) -> dict:
    """List repository code quality findings."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        data = github_json(project, "/code-quality/findings", query={"ref": validate_ref(ref, "quality ref") if ref else "", "per_page": safe_limit, "page": safe_page})
        items = data.get("findings", data if isinstance(data, list) else [])
        findings = [{"id": item.get("id"), "rule_id": item.get("rule_id"), "severity": item.get("severity"), "message": item.get("message"), "path": item.get("path"), "start_line": item.get("start_line"), "end_line": item.get("end_line"), "state": item.get("state"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at")} for item in items[:safe_limit]]
        return {"ok": True, "count": len(findings), "page": safe_page, "truncated": len(findings) == safe_limit, "next_page": safe_page + 1 if len(findings) == safe_limit else None, "findings": findings}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_secret_scanning_bypass_requests(project: ProjectName, status: Literal["pending", "approved", "denied", "cancelled", "completed", "expired", "all"] = "pending", limit: int = 50, page: int = 1) -> dict:
    """List delegated push-protection bypass requests."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        data = github_json(project, "/bypass-requests/secret-scanning", query={"status": "" if status == "all" else status, "per_page": safe_limit, "page": safe_page})
        items = data.get("bypass_requests", data if isinstance(data, list) else [])
        requests = [{"number": item.get("number"), "status": item.get("status"), "reason": item.get("reason"), "requester": compact_user(item.get("requester")), "reviewer": compact_user(item.get("reviewer")), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "expires_at": item.get("expires_at"), "html_url": item.get("html_url")} for item in items[:safe_limit]]
        return {"ok": True, "count": len(requests), "page": safe_page, "truncated": len(requests) == safe_limit, "next_page": safe_page + 1 if len(requests) == safe_limit else None, "bypass_requests": requests}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_secret_scanning_bypass_request(project: ProjectName, request_number: int) -> dict:
    """Read one delegated push-protection bypass request."""
    try:
        number = require_positive_id(request_number, "request_number")
        item = github_json(project, f"/bypass-requests/secret-scanning/{number}")
        return {"ok": True, "bypass_request": {"number": item.get("number"), "status": item.get("status"), "reason": item.get("reason"), "requester": compact_user(item.get("requester")), "reviewer": compact_user(item.get("reviewer")), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "expires_at": item.get("expires_at"), "html_url": item.get("html_url")}}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_repository_security_advisories(project: ProjectName, state: Literal["triage", "draft", "published", "closed", "all"] = "all", limit: int = 50) -> dict:
    """List repository security advisories, including authorized private drafts."""
    try:
        safe_limit = max(1, min(limit, 100))
        items = github_json(project, "/security-advisories", query={"state": "" if state == "all" else state, "per_page": safe_limit})
        advisories = [
            {"ghsa_id": item.get("ghsa_id"), "cve_id": item.get("cve_id"), "summary": item.get("summary"), "severity": item.get("severity"), "state": item.get("state"), "identifiers": item.get("identifiers"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "published_at": item.get("published_at"), "closed_at": item.get("closed_at"), "html_url": item.get("html_url")}
            for item in items[:safe_limit]
        ]
        return {"ok": True, "count": len(advisories), "truncated": len(advisories) == safe_limit, "advisories": advisories}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_repository_security_advisory(project: ProjectName, ghsa_id: str) -> dict:
    """Read one repository security advisory by GHSA identifier."""
    try:
        ghsa = ghsa_id.strip().upper()
        if not re.fullmatch(r"GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}", ghsa):
            return {"ok": False, "error": "Invalid GHSA identifier"}
        item = github_json(project, f"/security-advisories/{ghsa}")
        return {"ok": True, "advisory": {"ghsa_id": item.get("ghsa_id"), "cve_id": item.get("cve_id"), "summary": item.get("summary"), "description": item.get("description"), "severity": item.get("severity"), "state": item.get("state"), "identifiers": item.get("identifiers"), "cwe_ids": item.get("cwe_ids"), "vulnerabilities": item.get("vulnerabilities"), "collaborating_users": item.get("collaborating_users"), "collaborating_teams": item.get("collaborating_teams"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "published_at": item.get("published_at"), "closed_at": item.get("closed_at"), "html_url": item.get("html_url")}}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_create_repository_security_advisory(project: ProjectName, summary: str, description: str, severity: Literal["low", "medium", "high", "critical"], ecosystem: Literal["rubygems", "npm", "pip", "maven", "nuget", "composer", "go", "rust", "erlang", "actions", "pub", "other", "swift"], package_name: str, vulnerable_version_range: str, patched_versions: str = "", cwe_ids: list[str] = [], confirmation: str = "") -> dict:
    """Create a draft repository security advisory with the agent-supplied operation marker."""
    try:
        clean_summary = validate_title(summary, "advisory summary")
        clean_description = validate_body(description, 60_000)
        if ecosystem not in {"rubygems", "npm", "pip", "maven", "nuget", "composer", "go", "rust", "erlang", "actions", "pub", "other", "swift"}:
            return {"ok": False, "error": "Unsupported package ecosystem"}
        clean_package = validate_title(package_name, "package name")
        clean_range = validate_body(vulnerable_version_range, 256)
        if not clean_range:
            return {"ok": False, "error": "vulnerable_version_range is required"}
        clean_cwes = [item.strip().upper() for item in cwe_ids[:20]]
        if len(cwe_ids) > 20 or any(not re.fullmatch(r"CWE-[1-9][0-9]{0,5}", item) for item in clean_cwes):
            return {"ok": False, "error": "Invalid CWE identifiers"}
        required = f"CREATE SECURITY ADVISORY {clean_summary}"
        if confirmation.strip() != required:
            return {"ok": False, "error": f"Security advisory creation requires confirmation: {required}"}
        vulnerability = {"package": {"ecosystem": ecosystem, "name": clean_package}, "vulnerable_version_range": clean_range, "patched_versions": validate_body(patched_versions, 256) or None}
        payload: dict[str, Any] = {"summary": clean_summary, "description": clean_description, "severity": severity, "vulnerabilities": [vulnerability]}
        if clean_cwes: payload["cwe_ids"] = clean_cwes
        with project_lock(project):
            result = github_write_json(project, "/security-advisories", method="POST", body=payload, audit_action="github_create_repository_security_advisory")
        item = result["data"]
        return {"ok": True, "status": result["status"], "advisory": {"ghsa_id": item.get("ghsa_id"), "summary": item.get("summary"), "severity": item.get("severity"), "state": item.get("state"), "created_at": item.get("created_at"), "html_url": item.get("html_url")}}
    except Exception as error:
        audit("github_create_repository_security_advisory", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_update_repository_security_advisory(project: ProjectName, ghsa_id: str, summary: str | None = None, description: str | None = None, severity: Literal["low", "medium", "high", "critical"] | None = None, state: Literal["draft", "published", "closed"] | None = None, confirmation: str = "") -> dict:
    """Update or publish a repository security advisory with the agent-supplied operation marker."""
    try:
        ghsa = ghsa_id.strip().upper()
        if not re.fullmatch(r"GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}", ghsa):
            return {"ok": False, "error": "Invalid GHSA identifier"}
        payload: dict[str, Any] = {}
        if summary is not None: payload["summary"] = validate_title(summary, "advisory summary")
        if description is not None: payload["description"] = validate_body(description, 60_000)
        if severity is not None: payload["severity"] = severity
        if state is not None: payload["state"] = state
        if not payload:
            return {"ok": False, "error": "No advisory updates were supplied"}
        required = f"UPDATE SECURITY ADVISORY {ghsa}"
        if state == "published": required = f"PUBLISH SECURITY ADVISORY {ghsa}"
        if confirmation.strip() != required:
            return {"ok": False, "error": f"Security advisory update requires confirmation: {required}"}
        with project_lock(project):
            result = github_write_json(project, f"/security-advisories/{ghsa}", method="PATCH", body=payload, audit_action="github_update_repository_security_advisory")
        item = result["data"]
        return {"ok": True, "status": result["status"], "advisory": {"ghsa_id": item.get("ghsa_id"), "summary": item.get("summary"), "severity": item.get("severity"), "state": item.get("state"), "updated_at": item.get("updated_at"), "published_at": item.get("published_at"), "closed_at": item.get("closed_at"), "html_url": item.get("html_url")}}
    except Exception as error:
        audit("github_update_repository_security_advisory", project, False, str(error))
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_sbom(project: ProjectName, limit: int = 200) -> dict:
    """Export a bounded SPDX SBOM summary from the dependency graph."""
    try:
        data = github_json(project, "/dependency-graph/sbom")
        sbom = data.get("sbom", data); packages = sbom.get("packages", [])[:max(1, min(limit, 1000))]
        compact = [{"SPDXID": item.get("SPDXID"), "name": item.get("name"), "versionInfo": item.get("versionInfo"), "licenseDeclared": item.get("licenseDeclared"), "licenseConcluded": item.get("licenseConcluded"), "externalRefs": item.get("externalRefs")} for item in packages]
        return {"ok": True, "name": sbom.get("name"), "documentNamespace": sbom.get("documentNamespace"), "count": len(compact), "truncated": len(sbom.get("packages", [])) > len(compact), "packages": compact}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_attestations(project: ProjectName, subject_digest: str, predicate_type: str = "", limit: int = 50) -> dict:
    """List repository attestations for a SHA-256 subject digest."""
    try:
        digest = validate_digest(subject_digest); safe_limit = max(1, min(limit, 100))
        data = github_json(project, "/attestations/" + quote_path_value(digest), query={"predicate_type": predicate_type.strip(), "per_page": safe_limit})
        items = data.get("attestations", [])[:safe_limit]
        attestations = [{"repository_id": item.get("repository_id"), "bundle_url": item.get("bundle_url"), "initiator": item.get("initiator")} for item in items]
        return {"ok": True, "subject_digest": digest, "count": len(attestations), "truncated": len(items) == safe_limit, "attestations": attestations}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_packages(project: ProjectName, package_type: Literal["npm", "maven", "rubygems", "docker", "nuget", "container"] = "container", visibility: Literal["public", "private", "internal", "all"] = "all", limit: int = 50, page: int = 1) -> dict:
    """List packages owned by the registered repository owner."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        owner_type = (github_json(project, "").get("owner") or {}).get("type"); account_json = github_org_json if owner_type == "Organization" else github_user_json
        items = account_json(project, "/packages", {"package_type": package_type, "visibility": "" if visibility == "all" else visibility, "per_page": safe_limit, "page": safe_page})
        packages = [{"id": item.get("id"), "name": item.get("name"), "package_type": item.get("package_type"), "visibility": item.get("visibility"), "version_count": item.get("version_count"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "html_url": item.get("html_url")} for item in items[:safe_limit]]
        return {"ok": True, "count": len(packages), "page": safe_page, "truncated": len(packages) == safe_limit, "packages": packages}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_package_versions(project: ProjectName, package_type: Literal["npm", "maven", "rubygems", "docker", "nuget", "container"], package_name: str, state: Literal["active", "deleted"] = "active", limit: int = 50, page: int = 1) -> dict:
    """List versions for a package owned by the repository owner."""
    try:
        name = quote_path_value(validate_title(package_name, "package name")); safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        owner_type = (github_json(project, "").get("owner") or {}).get("type"); account_json = github_org_json if owner_type == "Organization" else github_user_json
        items = account_json(project, f"/packages/{package_type}/{name}/versions", {"state": state, "per_page": safe_limit, "page": safe_page})
        versions = [{"id": item.get("id"), "name": item.get("name"), "url": item.get("url"), "package_html_url": item.get("package_html_url"), "created_at": item.get("created_at"), "updated_at": item.get("updated_at"), "metadata": item.get("metadata")} for item in items[:safe_limit]]
        return {"ok": True, "count": len(versions), "page": safe_page, "truncated": len(versions) == safe_limit, "versions": versions}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_create_attestation(project: ProjectName, bundle: dict[str, Any], confirmation: str = "") -> dict:
    """Store a Sigstore attestation bundle with the agent-supplied operation marker."""
    try:
        encoded = json.dumps(bundle, separators=(",", ":"))
        if len(encoded) > 2_000_000 or not isinstance(bundle.get("mediaType"), str) or not isinstance(bundle.get("verificationMaterial"), dict) or not isinstance(bundle.get("dsseEnvelope"), dict):
            return {"ok": False, "error": "Invalid or oversized Sigstore bundle"}
        if redact_github_text(encoded) != encoded: return {"ok": False, "error": "Sensitive attestation bundle blocked"}
        if confirmation.strip() != "CREATE ATTESTATION": return {"ok": False, "error": "Attestation creation requires confirmation: CREATE ATTESTATION"}
        with project_lock(project): result = github_write_json(project, "/attestations", method="POST", body={"bundle": bundle}, audit_action="github_create_attestation")
        return {"ok": True, "status": result["status"], "attestation": result["data"]}
    except Exception as error:
        audit("github_create_attestation", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_submit_dependency_snapshot(project: ProjectName, snapshot: dict[str, Any], confirmation: str = "") -> dict:
    """Submit a dependency graph snapshot with the agent-supplied operation marker."""
    try:
        encoded = json.dumps(snapshot, separators=(",", ":")); required = {"version", "job", "sha", "ref", "detector", "manifests"}
        if len(encoded) > 5_000_000 or not required.issubset(snapshot) or redact_github_text(encoded) != encoded:
            return {"ok": False, "error": "Invalid, sensitive, or oversized dependency snapshot"}
        if confirmation.strip() != "SUBMIT DEPENDENCY SNAPSHOT": return {"ok": False, "error": "Dependency submission requires confirmation: SUBMIT DEPENDENCY SNAPSHOT"}
        with project_lock(project): result = github_write_json(project, "/dependency-graph/snapshots", method="POST", body=snapshot, audit_action="github_submit_dependency_snapshot")
        return {"ok": True, "status": result["status"], "snapshot": result["data"]}
    except Exception as error:
        audit("github_submit_dependency_snapshot", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_artifact_metadata(project: ProjectName, subject_digest: str) -> dict:
    """List organization storage and deployment records for an artifact digest."""
    try:
        digest = validate_digest(subject_digest); path = "/artifacts/" + quote_path_value(digest) + "/metadata/"
        storage = github_org_json(project, path + "storage-records")
        deployments = github_org_json(project, path + "deployment-records")
        return {"ok": True, "subject_digest": digest, "storage_records": storage.get("storage_records", []), "deployment_records": deployments.get("deployment_records", [])}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_create_artifact_storage_record(project: ProjectName, name: str, subject_digest: str, registry_url: str, artifact_url: str = "", version: str = "", repository: str = "", status: Literal["active", "eol", "deleted"] = "active", confirmation: str = "") -> dict:
    """Create an organization artifact storage record with the agent-supplied operation marker."""
    try:
        digest = validate_digest(subject_digest); clean_name = validate_title(name, "artifact name")
        required = f"STORE ARTIFACT {clean_name}"
        if confirmation.strip() != required: return {"ok": False, "error": f"Storage record requires confirmation: {required}"}
        payload = {"name": clean_name, "digest": digest, "registry_url": validate_external_url(registry_url, "registry_url"), "status": status, "github_repository": github_repo(project), "return_records": True}
        if artifact_url: payload["artifact_url"] = validate_external_url(artifact_url, "artifact_url")
        if version: payload["version"] = validate_title(version, "version")
        if repository: payload["repository"] = validate_title(repository, "registry repository")
        with project_lock(project): result = github_org_write_json(project, "/artifacts/metadata/storage-record", body=payload, audit_action="github_create_artifact_storage_record")
        return {"ok": True, "status": result["status"], "records": result["data"]}
    except Exception as error:
        audit("github_create_artifact_storage_record", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_create_artifact_deployment_record(project: ProjectName, name: str, subject_digest: str, logical_environment: str, deployment_name: str, status: Literal["deployed", "decommissioned"] = "deployed", physical_environment: str = "", cluster: str = "", version: str = "", runtime_risks: list[Literal["critical-resource", "internet-exposed", "lateral-movement", "sensitive-data"]] = [], confirmation: str = "") -> dict:
    """Create or update an artifact deployment record with the agent-supplied operation marker."""
    try:
        digest = validate_digest(subject_digest); clean_name = validate_title(name, "artifact name")
        required = f"DEPLOY ARTIFACT {clean_name} TO {logical_environment.strip()}"
        if confirmation.strip() != required: return {"ok": False, "error": f"Deployment record requires confirmation: {required}"}
        payload = {"name": clean_name, "digest": digest, "status": status, "logical_environment": validate_title(logical_environment, "logical environment"), "deployment_name": validate_title(deployment_name, "deployment name"), "runtime_risks": list(dict.fromkeys(runtime_risks)), "github_repository": github_repo(project), "return_records": True}
        if physical_environment: payload["physical_environment"] = validate_title(physical_environment, "physical environment")
        if cluster: payload["cluster"] = validate_title(cluster, "cluster")
        if version: payload["version"] = validate_title(version, "version")
        with project_lock(project): result = github_org_write_json(project, "/artifacts/metadata/deployment-record", body=payload, audit_action="github_create_artifact_deployment_record")
        return {"ok": True, "status": result["status"], "records": result["data"]}
    except Exception as error:
        audit("github_create_artifact_deployment_record", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_labels(project: ProjectName, limit: int = 50, page: int = 1) -> dict:
    """List repository labels."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        items = github_json(project, "/labels", query={"per_page": safe_limit, "page": safe_page})
        labels = [{"name": item.get("name"), "color": item.get("color"), "description": item.get("description"), "default": item.get("default")} for item in items[:safe_limit]]
        return {"ok": True, "count": len(labels), "page": safe_page, "truncated": len(labels) == safe_limit, "labels": labels}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_upsert_label(project: ProjectName, name: str, color: str, description: str = "", new_name: str = "", confirmation: str = "") -> dict:
    """Create or update a label with the agent-supplied operation marker."""
    try:
        clean_name = validate_title(name, "label name"); clean_color = color.strip().lstrip("#").lower()
        if not re.fullmatch(r"[0-9a-f]{6}", clean_color): return {"ok": False, "error": "Label color must be six hexadecimal characters"}
        required = f"UPSERT LABEL {clean_name}"
        if confirmation.strip() != required: return {"ok": False, "error": f"Label change requires confirmation: {required}"}
        path = "/labels/" + quote_path_value(clean_name); payload = {"new_name": validate_title(new_name, "new label name") if new_name else clean_name, "color": clean_color, "description": validate_body(description, 100, "description")}
        try: github_json(project, path); method = "PATCH"
        except Exception: path = "/labels"; method = "POST"; payload["name"] = payload.pop("new_name")
        with project_lock(project): result = github_write_json(project, path, method=method, body=payload, audit_action="github_upsert_label")
        return {"ok": True, "status": result["status"], "label": result["data"]}
    except Exception as error:
        audit("github_upsert_label", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_milestones(project: ProjectName, state: Literal["open", "closed", "all"] = "open", limit: int = 50, page: int = 1) -> dict:
    """List repository milestones."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        items = github_json(project, "/milestones", query={"state": state, "per_page": safe_limit, "page": safe_page})
        milestones = [{"number": item.get("number"), "title": item.get("title"), "state": item.get("state"), "description": item.get("description"), "due_on": item.get("due_on"), "open_issues": item.get("open_issues"), "closed_issues": item.get("closed_issues")} for item in items[:safe_limit]]
        return {"ok": True, "count": len(milestones), "page": safe_page, "truncated": len(milestones) == safe_limit, "milestones": milestones}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_upsert_milestone(project: ProjectName, title: str, milestone_number: int = 0, state: Literal["open", "closed"] = "open", description: str = "", due_on: str = "", confirmation: str = "") -> dict:
    """Create or update a milestone with the agent-supplied operation marker."""
    try:
        clean_title = validate_title(title, "milestone title"); required = f"UPSERT MILESTONE {clean_title}"
        if confirmation.strip() != required: return {"ok": False, "error": f"Milestone change requires confirmation: {required}"}
        payload = {"title": clean_title, "state": state, "description": validate_body(description, 1000, "description")}
        if due_on:
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", due_on): return {"ok": False, "error": "due_on must be an ISO UTC timestamp"}
            payload["due_on"] = due_on
        path = "/milestones" if milestone_number <= 0 else f"/milestones/{require_positive_id(milestone_number, 'milestone number')}"; method = "POST" if milestone_number <= 0 else "PATCH"
        with project_lock(project): result = github_write_json(project, path, method=method, body=payload, audit_action="github_upsert_milestone")
        return {"ok": True, "status": result["status"], "milestone": result["data"]}
    except Exception as error:
        audit("github_upsert_milestone", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_requested_reviewers(project: ProjectName, pull_number: int) -> dict:
    """List users and teams currently requested to review a pull request."""
    try:
        number = require_positive_id(pull_number, "pull number"); data = github_json(project, f"/pulls/{number}/requested_reviewers")
        users = [compact_user(item) for item in data.get("users", [])]
        teams = [{"id": item.get("id"), "name": item.get("name"), "slug": item.get("slug")} for item in data.get("teams", [])]
        return {"ok": True, "pull_number": number, "users": users, "teams": teams}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_request_pull_request_reviewers(project: ProjectName, pull_number: int, reviewers: list[str] = [], team_reviewers: list[str] = [], confirmation: str = "") -> dict:
    """Request pull request reviewers with the agent-supplied operation marker."""
    try:
        number = require_positive_id(pull_number, "pull number")
        clean_users = list(dict.fromkeys(validate_title(item, "reviewer") for item in reviewers))[:15]
        clean_teams = list(dict.fromkeys(validate_title(item, "team reviewer") for item in team_reviewers))[:15]
        if not clean_users and not clean_teams: return {"ok": False, "error": "At least one reviewer or team is required"}
        required = f"REQUEST REVIEWERS PR #{number}"
        if confirmation.strip() != required: return {"ok": False, "error": f"Review request requires confirmation: {required}"}
        with project_lock(project): result = github_write_json(project, f"/pulls/{number}/requested_reviewers", method="POST", body={"reviewers": clean_users, "team_reviewers": clean_teams}, audit_action="github_request_pull_request_reviewers")
        return {"ok": True, "status": result["status"], "review_request": result["data"]}
    except Exception as error:
        audit("github_request_pull_request_reviewers", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_add_issue_assignees(project: ProjectName, issue_number: int, assignees: list[str], confirmation: str = "") -> dict:
    """Add issue or pull request assignees with the agent-supplied operation marker."""
    try:
        number = require_positive_id(issue_number, "issue number"); clean = list(dict.fromkeys(validate_title(item, "assignee") for item in assignees))[:10]
        if not clean: return {"ok": False, "error": "At least one assignee is required"}
        required = f"ASSIGN ISSUE #{number}"
        if confirmation.strip() != required: return {"ok": False, "error": f"Assignment requires confirmation: {required}"}
        with project_lock(project): result = github_write_json(project, f"/issues/{number}/assignees", method="POST", body={"assignees": clean}, audit_action="github_add_issue_assignees")
        return {"ok": True, "status": result["status"], "issue": compact_issue(result["data"])}
    except Exception as error:
        audit("github_add_issue_assignees", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_discussions(project: ProjectName, limit: int = 20) -> dict:
    """List discussion categories and recent repository discussions."""
    try:
        owner, repo = github_repo(project).split("/", 1); safe_limit = max(1, min(limit, 50))
        query = "query($owner:String!,$repo:String!,$limit:Int!){repository(owner:$owner,name:$repo){discussionCategories(first:100){nodes{id name slug}} discussions(first:$limit,orderBy:{field:UPDATED_AT,direction:DESC}){nodes{id number title url createdAt updatedAt author{login} category{id name} answerChosenAt comments{totalCount}}}}}"
        data = github_graphql(project, query, {"owner": owner, "repo": repo, "limit": safe_limit})
        repository = data.get("repository") or {}; nodes = repository.get("discussions", {}).get("nodes", [])
        discussions = [{"id": item.get("id"), "number": item.get("number"), "title": item.get("title"), "url": item.get("url"), "author": (item.get("author") or {}).get("login"), "category": item.get("category"), "comments": (item.get("comments") or {}).get("totalCount"), "answer_chosen_at": item.get("answerChosenAt"), "updated_at": item.get("updatedAt")} for item in nodes]
        return {"ok": True, "count": len(discussions), "categories": repository.get("discussionCategories", {}).get("nodes", []), "discussions": discussions}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_discussion(project: ProjectName, discussion_number: int, comment_limit: int = 50) -> dict:
    """Read one repository discussion and bounded comments."""
    try:
        owner, repo = github_repo(project).split("/", 1); number = require_positive_id(discussion_number, "discussion number"); safe_limit = max(1, min(comment_limit, 100))
        query = "query($owner:String!,$repo:String!,$number:Int!,$limit:Int!){repository(owner:$owner,name:$repo){discussion(number:$number){id number title body url createdAt updatedAt author{login} category{id name} answerChosenAt comments(first:$limit){nodes{id body createdAt updatedAt author{login} isAnswer}}}}}"
        data = github_graphql(project, query, {"owner": owner, "repo": repo, "number": number, "limit": safe_limit}); item = (data.get("repository") or {}).get("discussion")
        if not item: return {"ok": False, "error": "Discussion not found"}
        comments = item.pop("comments", {}).get("nodes", [])
        return {"ok": True, "discussion": item, "comments": comments, "comment_count": len(comments)}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_create_discussion(project: ProjectName, category_id: str, title: str, body: str, confirmation: str = "") -> dict:
    """Create a repository discussion with the agent-supplied operation marker."""
    try:
        clean_title = validate_title(title, "discussion title"); clean_body = validate_body(body, 60000, "discussion body")
        required = f"CREATE DISCUSSION {clean_title}"
        if confirmation.strip() != required: return {"ok": False, "error": f"Discussion creation requires confirmation: {required}"}
        owner, repo = github_repo(project).split("/", 1)
        repository_query = "query($owner:String!,$repo:String!){repository(owner:$owner,name:$repo){id}}"; repository_id = github_graphql(project, repository_query, {"owner": owner, "repo": repo})["repository"]["id"]
        query = "mutation($repository:ID!,$category:ID!,$title:String!,$body:String!){createDiscussion(input:{repositoryId:$repository,categoryId:$category,title:$title,body:$body}){discussion{id number title url}}}"
        with project_lock(project): data = github_graphql(project, query, {"repository": repository_id, "category": validate_title(category_id, "category id"), "title": clean_title, "body": clean_body}, "github_create_discussion")
        return {"ok": True, "discussion": data["createDiscussion"]["discussion"]}
    except Exception as error:
        audit("github_create_discussion", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_comment_discussion(project: ProjectName, discussion_id: str, body: str, reply_to_id: str = "", confirmation: str = "") -> dict:
    """Add a discussion comment or reply with the agent-supplied operation marker."""
    try:
        clean_body = validate_body(body, 60000, "comment body"); clean_id = validate_title(discussion_id, "discussion id")
        required = f"COMMENT DISCUSSION {clean_id}"
        if confirmation.strip() != required: return {"ok": False, "error": f"Discussion comment requires confirmation: {required}"}
        query = "mutation($discussion:ID!,$body:String!,$reply:ID){addDiscussionComment(input:{discussionId:$discussion,body:$body,replyToId:$reply}){comment{id body url createdAt}}}"
        with project_lock(project): data = github_graphql(project, query, {"discussion": clean_id, "body": clean_body, "reply": validate_title(reply_to_id, "reply id") if reply_to_id else None}, "github_comment_discussion")
        return {"ok": True, "comment": data["addDiscussionComment"]["comment"]}
    except Exception as error:
        audit("github_comment_discussion", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_pull_request_queue_state(project: ProjectName, pull_number: int) -> dict:
    """Read a pull request's merge queue state."""
    try:
        owner, repo = github_repo(project).split("/", 1); number = require_positive_id(pull_number, "pull number")
        query = "query($owner:String!,$repo:String!,$number:Int!){repository(owner:$owner,name:$repo){pullRequest(number:$number){id number url mergeQueueEntry{id position state estimatedTimeToMerge}}}}"
        data = github_graphql(project, query, {"owner": owner, "repo": repo, "number": number}); item = (data.get("repository") or {}).get("pullRequest")
        if not item: return {"ok": False, "error": "Pull request not found"}
        return {"ok": True, "pull_request": item, "queued": item.get("mergeQueueEntry") is not None}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_set_pull_request_queue_state(project: ProjectName, pull_number: int, action: Literal["enqueue", "dequeue"], confirmation: str = "") -> dict:
    """Add or remove a pull request from the merge queue with the agent-supplied operation marker."""
    try:
        owner, repo = github_repo(project).split("/", 1); number = require_positive_id(pull_number, "pull number")
        required = f"{action.upper()} PR #{number}"
        if confirmation.strip() != required: return {"ok": False, "error": f"Merge queue change requires confirmation: {required}"}
        query = "query($owner:String!,$repo:String!,$number:Int!){repository(owner:$owner,name:$repo){pullRequest(number:$number){id mergeQueueEntry{id}}}}"; pull = github_graphql(project, query, {"owner": owner, "repo": repo, "number": number})["repository"]["pullRequest"]
        if not pull: return {"ok": False, "error": "Pull request not found"}
        if action == "enqueue": mutation = "mutation($id:ID!){enqueuePullRequest(input:{pullRequestId:$id}){mergeQueueEntry{id position state estimatedTimeToMerge}}}"; variables = {"id": pull["id"]}; key = "enqueuePullRequest"
        else: mutation = "mutation($id:ID!){dequeuePullRequest(input:{id:$id}){mergeQueueEntry{id position state}}}"; variables = {"id": pull["id"]}; key = "dequeuePullRequest"
        with project_lock(project): data = github_graphql(project, mutation, variables, "github_set_pull_request_queue_state")
        return {"ok": True, "action": action, "merge_queue_entry": data[key].get("mergeQueueEntry")}
    except Exception as error:
        audit("github_set_pull_request_queue_state", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_update_discussion(project: ProjectName, discussion_id: str, title: str | None = None, body: str | None = None, category_id: str | None = None, confirmation: str = "") -> dict:
    """Update a discussion with the agent-supplied operation marker."""
    try:
        clean_id = validate_title(discussion_id, "discussion id")
        if title is None and body is None and category_id is None: return {"ok": False, "error": "At least one discussion change is required"}
        required = f"UPDATE DISCUSSION {clean_id}"
        if confirmation.strip() != required: return {"ok": False, "error": f"Discussion update requires confirmation: {required}"}
        variables = {"id": clean_id, "title": validate_title(title, "discussion title") if title is not None else None, "body": validate_body(body, 60000, "discussion body") if body is not None else None, "category": validate_title(category_id, "category id") if category_id is not None else None}
        query = "mutation($id:ID!,$title:String,$body:String,$category:ID){updateDiscussion(input:{discussionId:$id,title:$title,body:$body,categoryId:$category}){discussion{id number title body url category{id name} updatedAt}}}"
        with project_lock(project): data = github_graphql(project, query, variables, "github_update_discussion")
        return {"ok": True, "discussion": data["updateDiscussion"]["discussion"]}
    except Exception as error:
        audit("github_update_discussion", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_repository_settings(project: ProjectName) -> dict:
    """Read bounded repository administration settings."""
    try:
        repo = github_json(project, "")
        fields = ("id", "name", "full_name", "description", "homepage", "visibility", "private", "archived", "default_branch", "has_issues", "has_projects", "has_wiki", "has_discussions", "allow_squash_merge", "allow_merge_commit", "allow_rebase_merge", "allow_auto_merge", "delete_branch_on_merge", "web_commit_signoff_required")
        return {"ok": True, "settings": {key: repo.get(key) for key in fields}}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_update_repository_settings(project: ProjectName, name: str | None = None, description: str | None = None, homepage: str | None = None, has_issues: bool | None = None, has_projects: bool | None = None, has_wiki: bool | None = None, has_discussions: bool | None = None, allow_squash_merge: bool | None = None, allow_merge_commit: bool | None = None, allow_rebase_merge: bool | None = None, allow_auto_merge: bool | None = None, delete_branch_on_merge: bool | None = None, web_commit_signoff_required: bool | None = None, confirmation: str = "") -> dict:
    """Update non-destructive repository settings with the agent-supplied operation marker."""
    try:
        payload: dict[str, Any] = {}
        if name is not None:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", name.strip()): return {"ok": False, "error": "Invalid repository name"}
            payload["name"] = name.strip()
        if description is not None: payload["description"] = validate_body(description, 350, "description")
        if homepage is not None: payload["homepage"] = validate_external_url(homepage) if homepage else ""
        toggles = {"has_issues": has_issues, "has_projects": has_projects, "has_wiki": has_wiki, "has_discussions": has_discussions, "allow_squash_merge": allow_squash_merge, "allow_merge_commit": allow_merge_commit, "allow_rebase_merge": allow_rebase_merge, "allow_auto_merge": allow_auto_merge, "delete_branch_on_merge": delete_branch_on_merge, "web_commit_signoff_required": web_commit_signoff_required}
        for key, value in toggles.items():
            if value is not None: payload[key] = bool(value)
        if not payload: return {"ok": False, "error": "At least one repository setting is required"}
        required = "UPDATE REPOSITORY SETTINGS"
        if confirmation.strip() != required: return {"ok": False, "error": f"Repository settings update requires confirmation: {required}"}
        with project_lock(project): result = github_write_json(project, "", method="PATCH", body=payload, audit_action="github_update_repository_settings")
        return {"ok": True, "status": result["status"], "updated": sorted(payload), "settings": result["data"]}
    except Exception as error:
        audit("github_update_repository_settings", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_collaborators(project: ProjectName, affiliation: Literal["outside", "direct", "all"] = "all", permission: Literal["pull", "triage", "push", "maintain", "admin", "all"] = "all", limit: int = 50, page: int = 1) -> dict:
    """List direct and outside repository collaborators."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        items = github_json(project, "/collaborators", query={"affiliation": affiliation, "permission": "" if permission == "all" else permission, "per_page": safe_limit, "page": safe_page})
        collaborators = [{"login": item.get("login"), "id": item.get("id"), "type": item.get("type"), "role_name": item.get("role_name"), "permissions": item.get("permissions"), "html_url": item.get("html_url")} for item in items[:safe_limit]]
        return {"ok": True, "count": len(collaborators), "page": safe_page, "truncated": len(collaborators) == safe_limit, "collaborators": collaborators}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_upsert_collaborator(project: ProjectName, username: str, permission: Literal["pull", "triage", "push", "maintain", "admin"] = "pull", confirmation: str = "") -> dict:
    """Invite or update a collaborator with the agent-supplied operation marker."""
    try:
        clean = validate_title(username, "username")
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", clean): return {"ok": False, "error": "Invalid GitHub username"}
        required = f"GRANT {permission} TO {clean}"
        if confirmation.strip() != required: return {"ok": False, "error": f"Collaborator change requires confirmation: {required}"}
        with project_lock(project): result = github_write_json(project, f"/collaborators/{quote_path_value(clean)}", method="PUT", body={"permission": permission}, audit_action="github_upsert_collaborator")
        invitation = result["data"] if isinstance(result["data"], dict) else {}
        return {"ok": True, "status": result["status"], "username": clean, "permission": permission, "invitation": {"id": invitation.get("id"), "html_url": invitation.get("html_url")}}
    except Exception as error:
        audit("github_upsert_collaborator", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_repository_invitations(project: ProjectName, limit: int = 50, page: int = 1) -> dict:
    """List pending repository invitations."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        items = github_json(project, "/invitations", query={"per_page": safe_limit, "page": safe_page})
        invitations = [{"id": item.get("id"), "invitee": compact_user(item.get("invitee")), "inviter": compact_user(item.get("inviter")), "permissions": item.get("permissions"), "created_at": item.get("created_at"), "expired": item.get("expired"), "html_url": item.get("html_url")} for item in items[:safe_limit]]
        return {"ok": True, "count": len(invitations), "page": safe_page, "truncated": len(invitations) == safe_limit, "invitations": invitations}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_list_rulesets(project: ProjectName, include_parents: bool = True, limit: int = 50, page: int = 1) -> dict:
    """List repository rulesets, optionally including inherited rulesets."""
    try:
        safe_limit = max(1, min(limit, 100)); safe_page = max(1, min(page, 1000))
        items = github_json(project, "/rulesets", query={"includes_parents": str(bool(include_parents)).lower(), "per_page": safe_limit, "page": safe_page})
        rulesets = [{"id": item.get("id"), "name": item.get("name"), "target": item.get("target"), "source_type": item.get("source_type"), "source": item.get("source"), "enforcement": item.get("enforcement"), "node_id": item.get("node_id"), "links": item.get("_links")} for item in items[:safe_limit]]
        return {"ok": True, "count": len(rulesets), "page": safe_page, "truncated": len(rulesets) == safe_limit, "rulesets": rulesets}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_ruleset(project: ProjectName, ruleset_id: int, include_parents: bool = True) -> dict:
    """Read one repository ruleset."""
    try:
        rid = require_positive_id(ruleset_id, "ruleset id")
        item = github_json(project, f"/rulesets/{rid}", query={"includes_parents": str(bool(include_parents)).lower()})
        return {"ok": True, "ruleset": item}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_upsert_ruleset(project: ProjectName, name: str, target: Literal["branch", "tag", "push"], enforcement: Literal["disabled", "active", "evaluate"], conditions: dict[str, Any], rules: list[dict[str, Any]], bypass_actors: list[dict[str, Any]] = [], ruleset_id: int = 0, confirmation: str = "") -> dict:
    """Create or update a repository ruleset with the agent-supplied operation marker."""
    try:
        clean_name = validate_title(name, "ruleset name")
        if len(rules) > 100 or len(bypass_actors) > 100: return {"ok": False, "error": "Ruleset lists are too large"}
        encoded = json.dumps({"conditions": conditions, "rules": rules, "bypass_actors": bypass_actors}, separators=(",", ":"))
        if len(encoded) > 200_000 or redact_github_text(encoded) != encoded: return {"ok": False, "error": "Invalid, oversized, or sensitive ruleset payload"}
        payload: dict[str, Any] = {"name": clean_name, "target": target, "enforcement": enforcement, "conditions": conditions, "rules": rules}
        if bypass_actors: payload["bypass_actors"] = bypass_actors
        if ruleset_id:
            rid = require_positive_id(ruleset_id, "ruleset id")
            required = f"UPDATE RULESET {rid}"
            suffix = f"/rulesets/{rid}"; method: Literal["POST", "PUT"] = "PUT"
        else:
            required = f"CREATE RULESET {clean_name}"
            suffix = "/rulesets"; method = "POST"
        if confirmation.strip() != required: return {"ok": False, "error": f"Ruleset change requires confirmation: {required}"}
        with project_lock(project): result = github_write_json(project, suffix, method=method, body=payload, audit_action="github_upsert_ruleset")
        return {"ok": True, "status": result["status"], "ruleset": result["data"]}
    except Exception as error:
        audit("github_upsert_ruleset", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_get_custom_property_values(project: ProjectName) -> dict:
    """Read custom property values assigned to a repository."""
    try:
        items = github_json(project, "/properties/values")
        return {"ok": True, "count": len(items), "properties": items}
    except Exception as error:
        return {"ok": False, "error": redact_github_text(str(error))[:500]}


@mcp.tool()
def github_update_custom_property_values(project: ProjectName, properties: list[dict[str, Any]], confirmation: str = "") -> dict:
    """Set or unset repository custom property values with the agent-supplied operation marker."""
    try:
        if not properties or len(properties) > 100: return {"ok": False, "error": "Provide 1 through 100 custom properties"}
        normalized: list[dict[str, Any]] = []
        for item in properties:
            if not isinstance(item, dict) or set(item) != {"property_name", "value"}: return {"ok": False, "error": "Each custom property requires only property_name and value"}
            name = validate_title(str(item["property_name"]), "property name")
            value = item["value"]
            if value is not None and not isinstance(value, str) and not (isinstance(value, list) and all(isinstance(part, str) for part in value)): return {"ok": False, "error": f"Invalid value for custom property {name}"}
            normalized.append({"property_name": name, "value": value})
        encoded = json.dumps(normalized, separators=(",", ":"))
        if len(encoded) > 100_000 or redact_github_text(encoded) != encoded: return {"ok": False, "error": "Oversized or sensitive custom property payload"}
        required = "UPDATE CUSTOM PROPERTIES"
        if confirmation.strip() != required: return {"ok": False, "error": f"Custom property update requires confirmation: {required}"}
        with project_lock(project): result = github_write_json(project, "/properties/values", method="PATCH", body={"properties": normalized}, audit_action="github_update_custom_property_values")
        return {"ok": True, "status": result["status"], "updated": [item["property_name"] for item in normalized]}
    except Exception as error:
        audit("github_update_custom_property_values", project, False, str(error)); return {"ok": False, "error": redact_github_text(str(error))[:500]}


class AuthMiddleware:
    """ASGI gate for /mcp: per-agent token, legacy token, or OAuth token.

    Identity is placed in a context variable for list/call authorization
    and audit. Failed attempts are rate-limited per client IP and audited
    without ever recording the presented token.
    """

    def __init__(self, app: Any):
        self.app = app
        self.oauth = OAuthHandler(OAUTH_STORE, audit_fn=audit)
        self._failures: dict[str, list[float]] = {}
        self._failures_lock = threading.Lock()

    def _rate_limited(self, ip: str) -> bool:
        now = time.monotonic()
        with self._failures_lock:
            recent = [t for t in self._failures.get(ip, []) if now - t < 60]
            self._failures[ip] = recent
            return len(recent) >= 20

    def _record_failure(self, ip: str) -> None:
        with self._failures_lock:
            self._failures.setdefault(ip, []).append(time.monotonic())
            if len(self._failures) > 4096:
                self._failures.clear()

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        if scope.get("path") != "/mcp":
            if await self.oauth.handle(scope, receive, send):
                return
            await self._reject(send, 404, "Not found")
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                   for k, v in scope.get("headers", [])}
        client = scope.get("client") or ("", 0)
        ip = str(headers.get("x-forwarded-for", "").split(",")[0].strip() or client[0])
        if self._rate_limited(ip):
            await self._reject(send, 429, "Too many failed authentication attempts")
            return
        token = ""
        authorization = headers.get("authorization", "")
        if authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        elif headers.get("x-api-key"):
            token = headers["x-api-key"].strip()
        identity = authenticate_token(IDENTITY_STORE, token) if token else None
        if identity is None and token:
            base = public_base()
            identity = OAUTH_STORE.authenticate_access(token, f"{base}/mcp" if base else "")
        if identity is None:
            self._record_failure(ip)
            anonymous = Identity(agent_id="anonymous", auth_method="none", ip=ip)
            reset = CURRENT_IDENTITY.set(anonymous)
            try:
                audit("auth_failed", "", False, "invalid or missing token")
            finally:
                CURRENT_IDENTITY.reset(reset)
            await self._reject(send, 401, "Authentication required")
            return
        identity.ip = ip
        reset = CURRENT_IDENTITY.set(identity)
        try:
            await self.app(scope, receive, send)
        finally:
            CURRENT_IDENTITY.reset(reset)

    @staticmethod
    async def _reject(send: Any, status: int, message: str) -> None:
        public = public_base()
        challenge = "Bearer"
        if public:
            challenge += f', resource_metadata="{public}/.well-known/oauth-protected-resource/mcp", scope="moory:read"'
        body = json.dumps({"error": message}).encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"),
                                (b"www-authenticate", challenge.encode()),
                                (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


def build_app() -> Any:
    return AuthMiddleware(mcp.streamable_http_app(
        streamable_http_path="/mcp", stateless_http=True, json_response=True,
        host="127.0.0.1"))


def main() -> None:
    """Run the hardened local Streamable HTTP MCP transport."""
    import uvicorn
    # Bounded graceful shutdown: the unit's TimeoutStopSec=20
    # must not be spent waiting forever on stuck connections
    # (that ended in SIGKILL). limit_concurrency sheds excess
    # connections at the socket instead of queueing tasks that
    # only burn the quarter core; admission caps stay lower.
    uvicorn.run(build_app(), host="127.0.0.1", port=PORT,
                log_level="warning", timeout_graceful_shutdown=10,
                limit_concurrency=32)


if __name__ == "__main__":
    main()
