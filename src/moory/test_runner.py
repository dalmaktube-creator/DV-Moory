"""Server-side test-job client, snapshot staging and result parsing.

Phase 2b PR-2B3.  Moory stages a snapshot of the working tree (tracked
plus untracked, non-ignored files; never ``.git``, symlinks or
sensitive files) under ``state/test-staging/<id>`` and asks the
root-owned broker to run an operator profile on its own copy.  The
agent supplies only project, profile id and bounded selectors.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
from pathlib import Path
from typing import Any

try:
    from test_profiles import ProfileError, validate_selectors
except ImportError:
    from moory.test_profiles import ProfileError, validate_selectors

MAX_SNAPSHOT_FILES = 20_000
MAX_SNAPSHOT_BYTES = 256 * 1024 * 1024
MAX_SNAPSHOT_FILE_BYTES = 32 * 1024 * 1024
SENSITIVE_NAMES = {".env", ".ssh", ".npmrc", ".pypirc", ".netrc",
                   ".git-credentials", "auth.json", "credentials",
                   "credentials.json", "id_rsa", "id_ed25519", "secrets",
                   "service-account.json", "wallet.dat"}
SENSITIVE_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".jks", ".keystore",
                      ".db", ".sqlite", ".sqlite3", ".bak", ".backup",
                      ".dump", ".token")
JOB_ID_RE = re.compile(r"[a-f0-9]{32}\Z")


class RunnerError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _is_sensitive(relative: Path) -> bool:
    return any(part in SENSITIVE_NAMES or part.startswith(".env")
               for part in relative.parts) or \
        relative.name.lower().endswith(SENSITIVE_SUFFIXES)


def stage_snapshot(project_root: Path, files: list[str],
                   dest: Path) -> dict[str, Any]:
    """Copy ``files`` into ``dest`` in one pass.

    Content hash is computed while copying (the Bazel-style
    content-addressed snapshot pattern), so each file is read once,
    not three times.  A per-file stat guard (inode, size, mtime)
    refuses a tree that changes mid-copy; the fingerprint always
    describes the bytes actually staged.
    """
    clean: list[str] = []
    skipped = 0
    for relative in files:
        path = Path(relative)
        if path.is_absolute() or ".." in path.parts or not relative \
                or relative.startswith(".git/") or relative == ".git":
            skipped += 1
            continue
        if _is_sensitive(path):
            skipped += 1
            continue
        clean.append(relative)
    clean = sorted(dict.fromkeys(clean))
    if len(clean) > MAX_SNAPSHOT_FILES:
        raise RunnerError("snapshot_too_large", "snapshot exceeds file cap")
    dest.mkdir(parents=True, mode=0o750)
    total = 0
    copied = 0
    digest = hashlib.sha256()
    try:
        for relative in clean:
            source = project_root / relative
            digest.update(relative.encode())
            digest.update(b"\0")
            if source.is_symlink() or not source.is_file():
                skipped += 1
                digest.update(b"<missing>\0")
                continue
            before = source.stat()
            size = before.st_size
            if size > MAX_SNAPSHOT_FILE_BYTES:
                raise RunnerError("snapshot_too_large",
                                  f"snapshot file too large: {relative}")
            total += size
            if total > MAX_SNAPSHOT_BYTES:
                raise RunnerError("snapshot_too_large",
                                  "snapshot exceeds size cap")
            target = dest / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with open(source, "rb") as src, open(target, "wb") as dst:
                for chunk in iter(lambda: src.read(1024 * 1024), b""):
                    digest.update(chunk)
                    dst.write(chunk)
                    written += len(chunk)
            after = source.stat()
            if written != size or (before.st_ino, before.st_size,
                                    before.st_mtime_ns) != (
                    after.st_ino, after.st_size, after.st_mtime_ns):
                raise RunnerError(
                    "tree_changed",
                    "working tree changed while staging; retry when "
                    "it is stable")
            digest.update(b"\0")
            if before.st_mode & 0o111:
                target.chmod(0o750)
            copied += 1
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    return {"files": copied, "bytes": total, "skipped": skipped,
            "fingerprint": digest.hexdigest()}


class BrokerClient:
    """One JSON line over the broker Unix socket; bounded and timed."""

    def __init__(self, socket_path: str | Path, timeout: float = 15.0):
        self.socket_path = str(socket_path)
        self.timeout = timeout

    def request(self, payload: dict[str, Any],
                timeout: float | None = None) -> dict[str, Any]:
        # Attach copies a whole snapshot broker-side and runs in a
        # background thread, so it gets a long timeout; reserve /
        # status / cancel stay on the short default so a wedged
        # broker fails fast in the request path.
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(self.timeout if timeout is None else timeout)
                conn.connect(self.socket_path)
                conn.sendall((json.dumps(payload) + "\n").encode())
                data = b""
                while b"\n" not in data and len(data) <= 2_000_000:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
        except OSError as error:
            raise RunnerError(
                "broker_unavailable",
                # Keep the errno: "Permission denied" (socket directory
                # not traversable by moory) and "No such file" (broker
                # stopped) need different fixes, and hiding it made a
                # live-but-unreachable broker look simply stopped.
                f"test broker is not reachable ({error}); execution is "
                "disabled or the broker service is stopped") from error
        try:
            response = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as error:
            raise RunnerError("broker_unavailable",
                              "test broker returned an invalid response") from error
        if not isinstance(response, dict):
            raise RunnerError("broker_unavailable",
                              "test broker returned an invalid response")
        if not response.get("ok"):
            raise RunnerError(str(response.get("error_code", "broker_error")),
                              str(response.get("error", "broker error"))[:500])
        return response


# --- unittest result parsing --------------------------------------------------

_RAN_RE = re.compile(r"^Ran (\d+) tests? in ([\d.]+)s", re.MULTILINE)
_RESULT_RE = re.compile(
    r"^(OK|FAILED)(?: \(([^)]*)\))?\s*$", re.MULTILINE)
_TEST_LINE_RE = re.compile(
    r"^(\S+) \(([^)]+)\) \.\.\. (ok|FAIL|ERROR|skipped.*|expected failure|unexpected success)\s*$",
    re.MULTILINE)
_BLOCK_RE = re.compile(
    r"^={10,}\n(FAIL|ERROR): (\S+) \(([^)]+)\)\n-{10,}\n(.*?)(?=^={10,}\n|^Ran \d+ tests?|\Z)",
    re.MULTILINE | re.DOTALL)


def parse_unittest_output(text: str) -> dict[str, Any]:
    """Counts plus at most three root causes from unittest -v output."""
    passed = failed = errors = skipped = 0
    for _name, _where, outcome in _TEST_LINE_RE.findall(text):
        if outcome == "ok":
            passed += 1
        elif outcome == "FAIL":
            failed += 1
        elif outcome == "ERROR":
            errors += 1
        elif outcome.startswith("skipped"):
            skipped += 1
    ran_match = _RAN_RE.search(text)
    ran = int(ran_match.group(1)) if ran_match else None
    duration = float(ran_match.group(2)) if ran_match else None
    result_match = None
    for result_match in _RESULT_RE.finditer(text):
        pass
    verdict = None
    if result_match:
        verdict = "passed" if result_match.group(1) == "OK" else "failed"
        detail = result_match.group(2) or ""
        for key in ("failures", "errors", "skipped"):
            match = re.search(rf"{key}=(\d+)", detail)
            if match:
                if key == "failures":
                    failed = max(failed, int(match.group(1)))
                elif key == "errors":
                    errors = max(errors, int(match.group(1)))
                else:
                    skipped = max(skipped, int(match.group(1)))
    causes = []
    for kind, name, where, body in _BLOCK_RE.findall(text):
        lines = [line.strip() for line in body.strip().splitlines()
                 if line.strip()]
        message = lines[-1][:300] if lines else ""
        causes.append({"kind": kind.lower(), "test": f"{where}.{name}",
                       "message": message})
        if len(causes) >= 3:
            break
    return {
        "parser": "unittest",
        "verdict": verdict,
        "ran": ran,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
        "duration_seconds": duration,
        "root_causes": causes,
        "root_causes_truncated": (failed + errors) > len(causes),
    }


def human_summary(job: dict[str, Any],
                  parsed: dict[str, Any] | None) -> str:
    """One short human line for a job (clig.dev: brief success,
    actionable failure; machine fields stay beside it)."""
    status = str(job.get("status") or "unknown")
    project = str(job.get("project") or "?")
    selectors = job.get("selectors") or []
    scope = (f"{len(selectors)} test file(s)" if selectors
             else "all tests")
    if status in {"staging", "queued", "running", "cancelling"}:
        return f"◌ {status} — {project}, {scope}"
    if status == "cancelled":
        return f"■ cancelled — {project}, {scope}"
    if status == "timeout":
        return f"✖ timed out — {project}, {scope}; split the selection"
    if status == "error" or parsed is None:
        error = str(job.get("error") or "no test output").strip()
        return f"✖ error — {project}, {scope}: {error[:160]}"
    duration = parsed.get("duration_seconds")
    took = f" in {duration:.1f}s" if isinstance(duration, (int, float)) \
        else ""
    if parsed.get("verdict") == "passed":
        skipped = parsed.get("skipped") or 0
        extra = f", {skipped} skipped" if skipped else ""
        return (f"✔ {parsed.get('passed', 0)} passed{extra}{took} "
                f"— {project}, {scope}")
    failed = (parsed.get("failed") or 0) + (parsed.get("errors") or 0)
    causes = parsed.get("root_causes") or []
    first = ""
    if causes:
        first = f"; first: {causes[0].get('test', '')} — " \
                f"{causes[0].get('message', '')}"[:200]
    return (f"✖ {failed} failed, {parsed.get('passed', 0)} passed{took} "
            f"— {project}, {scope}{first}")


def format_job(job: dict[str, Any], detail: str = "summary",
               maximum_chars: int = 20_000) -> dict[str, Any]:
    """Shape a broker job for the agent with the usual detail budgets."""
    if detail not in {"summary", "evidence", "full"}:
        detail = "summary"
    maximum_chars = max(1_000, min(int(maximum_chars or 20_000), 60_000))
    output = str(job.get("output", ""))
    parsed = parse_unittest_output(output) if output else None
    budget = {"summary": 0, "evidence": 4_000, "full": maximum_chars}[detail]
    shown = output[-budget:] if budget else ""
    return {
        "ok": job.get("status") not in {"error"},
        "summary": human_summary(job, parsed),
        "job_id": job.get("job_id"),
        "project": job.get("project"),
        "profile_id": job.get("profile_id"),
        "selectors": job.get("selectors", []),
        "status": job.get("status"),
        "exit_code": job.get("exit_code"),
        "error": job.get("error", ""),
        "created_at": job.get("created_at", ""),
        "started_at": job.get("started_at", ""),
        "finished_at": job.get("finished_at", ""),
        "snapshot": job.get("snapshot", {}),
        "deduplicated": bool(job.get("deduplicated")),
        "result": parsed,
        "output": shown,
        "output_truncated": len(output) > len(shown),
        "output_chars": len(output),
        "detail": detail,
        "next_action": ("poll test_job_status" if job.get("status") in
                        {"staging", "queued", "running", "cancelling"} else
                        "full CI remains the final gate"),
    }
