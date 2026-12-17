#!/usr/bin/env python3
"""Moory server-to-server transfer.

Owner experience (the whole point): on the current server choose
"Transfer" in the Moory menu, which prints one short one-time bootstrap
link; run that single command on the new server and everything else is
automatic -- pinned install, encrypted bundle, staged restore, trial
decryption before the old server freezes, fencing of the old server,
and only the DNS change left to the owner.  The same domain is kept, so
passkeys, OAuth clients, per-agent tokens and the legacy token keep
working; Caddy obtains a fresh certificate after DNS moves.

This module is deliberately split into small, testable layers:

* bundle/manifest (this file): an ``age``-encrypted tar whose manifest
  lists every included file with size, mode and SHA-256, plus an
  explicit excludes list.  Import verifies everything before writing
  anything and fails loudly on tampering or version mismatch.
* transport + state machine: one-time link, staged receive, freeze /
  fence / cutover with epochs so two live primaries cannot exist.

Paths are resolved through :class:`Layout`; ``MOORY_TRANSFER_PREFIX``
relocates every absolute path under a prefix (used by tests to run two
fake servers side by side, and by staged installs).  Secrets never
travel in argv, environment or logs: bundles are encrypted to the new
server's one-time ``age`` recipient and the private key never leaves it.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

SCHEMA = 1
AGE_RECIPIENT_RE = re.compile(r"^age1[0-9a-z]{58}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")
TRANSFER_ROUTE = "/t"  # short public path; keeps the one-liner short


def _paint(text: str, code: str, stream=None) -> str:
    """Color only on a real terminal; pipes/NO_COLOR stay plain."""
    stream = sys.stdout if stream is None else stream
    if (not getattr(stream, "isatty", lambda: False)()
            or "NO_COLOR" in os.environ
            or os.environ.get("TERM") == "dumb"):
        return text
    return f"\033[{code}m{text}\033[0m"


def _ok(text: str) -> str:
    return _paint(text, "38;5;114")  # green: confirmed / OK


def _warn(text: str) -> str:
    return _paint(text, "38;5;221")  # amber: warning


def _info(text: str) -> str:
    return _paint(text, "38;5;80")  # cyan: guidance


def _heading(text: str) -> str:
    return _paint(text, "1;38;5;81")


def _command(text: str) -> str:
    return _paint(text, "1;38;5;255")

# Never transferred, by design (rebuilt on the new server or ephemeral).
EXCLUDES = [
    "venv/ (absolute paths; rebuilt)",
    "__pycache__/ and *.pyc (rebuilt)",
    "Caddy certificates/private keys (fresh ACME issuance after DNS)",
    "logs/ except logs/audit.jsonl (askpass/token temp files)",
    "OAuth authorization codes, enrollment/challenge state, access tokens (short-lived)",
    "update/Caddy backup directories and temp token files",
    "clean project clones (recloned from GitHub at the recorded HEAD)",
]

# dest (relative to prefix) -> (required, default mode)
STATIC_FILES: dict[str, tuple[bool, int]] = {
    "etc/moory/install.env": (True, 0o640),
    "etc/moory/caddy.env": (False, 0o600),
    "etc/moory/domain": (False, 0o600),
    "etc/moory/install-manifest.json": (False, 0o640),
    # Operator test-resource allocation travels; the enabled policy
    # (test-execution.json) deliberately does not, so execution stays
    # off on the new server until the operator enables it there.
    "etc/moory/test-resources.json": (False, 0o640),
    "srv/moory/config/projects.json": (True, 0o640),
    "srv/moory/config/github-auth.env": (False, 0o640),
    "srv/moory/config/github-token": (False, 0o640),
    "srv/moory/config/github-app.pem": (False, 0o640),
    "srv/moory/state/identities.json": (False, 0o600),
    "srv/moory/state/oauth.json": (False, 0o600),
    "srv/moory/logs/audit.jsonl": (False, 0o600),
}
LAB_FILES: dict[str, tuple[bool, int]] = {
    "etc/moory-lab/api.token": (False, 0o600),
    "etc/moory-lab/worker.key": (False, 0o600),
    "var/lib/moory-lab/queue.sqlite": (False, 0o660),
}


class TransferError(RuntimeError):
    pass


@dataclass
class Layout:
    """All absolute paths, optionally relocated under a prefix."""

    prefix: Path = field(default_factory=lambda: Path(os.environ.get("MOORY_TRANSFER_PREFIX", "/")))

    def p(self, dest: str) -> Path:
        return self.prefix / dest.lstrip("/")

    @property
    def root(self) -> Path:  # /srv/moory (or MOORY_ROOT from install.env)
        env = self.install_env()
        root = env.get("MOORY_ROOT", "/srv/moory")
        return self.p(root)

    @property
    def state_file(self) -> Path:
        return self.p("etc/moory/transfer-state.json")

    @property
    def session_file(self) -> Path:
        return self.p("etc/moory/transfer-session.json")

    def install_env(self) -> dict[str, str]:
        path = self.p("etc/moory/install.env")
        out: dict[str, str] = {}
        if path.is_file():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                m = re.match(r"^([A-Z][A-Z0-9_]*)=(.*)$", line.strip())
                if m:
                    out[m.group(1)] = m.group(2)
        return out

    def projects(self) -> dict:
        path = self.p("srv/moory/config/projects.json")
        if not path.is_file():
            # Registry lives under MOORY_ROOT when it is not /srv/moory.
            alt = self.root / "config/projects.json"
            path = alt if alt.is_file() else path
        if not path.is_file():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise TransferError(f"projects.json is unreadable: {exc}") from exc
        if not isinstance(data, dict):
            raise TransferError("projects.json must be a JSON object")
        return data

    def transfer_state(self) -> dict:
        if self.state_file.is_file():
            try:
                return json.loads(self.state_file.read_text(encoding="utf-8"))
            except ValueError:
                return {}
        return {}

    def write_transfer_state(self, state: dict) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(self.state_file)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _error_tail(raw: bytes | str, limit: int = 400) -> str:
    """Last part of a failed command's output: the real error is at the
    END (e.g. Caddy's JSON info logs first, "bind: address already in
    use" last), so showing the head hid the cause."""
    text = raw.decode(errors="replace") if isinstance(raw, bytes) else raw
    return text.strip()[-limit:]


def run(cmd: list[str], *, check: bool = True, timeout: int = 120,
        input_bytes: bytes | None = None,
        env: dict | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, input=input_bytes, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout, env=env)
    if check and proc.returncode != 0:
        raise TransferError(
            f"command failed ({proc.returncode}): {cmd[0]} "
            f"{_error_tail(proc.stderr or proc.stdout)}")
    return proc


# ---------------------------------------------------------------- age --
def ensure_age(layout: "Layout | None" = None, *, which=None,
               runner=None, euid: int | None = None) -> bool:
    """Guarantee ``age`` + ``age-keygen`` on the SOURCE server.

    Regression: an older install predated ``age`` joining the install
    dependencies and updates never installed it, so link creation
    printed a command and the destination only failed at /hello with
    "age is not installed".  Link creation now installs it first (the
    menu runs as root) or stops with a clear message BEFORE any
    command is shown.  Returns True when it had to install.
    """
    if layout is not None and str(layout.prefix) != "/":
        return False  # test/staged prefix: never apt on the host
    which = which or shutil.which
    if which("age") and which("age-keygen"):
        return False
    if (os.geteuid() if euid is None else euid) != 0:
        raise TransferError(
            "age is not installed on this server and Moory is not "
            "running as root, so it cannot install it. Run "
            "'sudo apt-get install -y age', then create the transfer "
            "link again. No command was created.")
    if not which("apt-get"):
        raise TransferError(
            "age is not installed on this server and apt-get was not "
            "found. Install the 'age' package, then create the "
            "transfer link again. No command was created.")
    print(_info("age is missing on this server; installing it first..."))
    runner = runner or run
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive",
               NEEDRESTART_MODE="l")
    try:
        runner(["apt-get", "update"], timeout=600, env=env)
        runner(["apt-get", "install", "--no-upgrade", "-y", "age"],
               timeout=600, env=env)
    except TransferError as exc:
        raise TransferError(
            f"could not install age automatically ({exc}). Run "
            "'sudo apt-get install -y age', then create the transfer "
            "link again. No command was created.") from exc
    if not (which("age") and which("age-keygen")):
        raise TransferError(
            "age is still not available after installing it. Run "
            "'sudo apt-get install -y age', then create the transfer "
            "link again. No command was created.")
    print(_ok("✓ age installed."))
    return True


def age_encrypt(recipient: str, plaintext: bytes) -> bytes:
    if not AGE_RECIPIENT_RE.match(recipient):
        raise TransferError("invalid age recipient")
    if not shutil.which("age"):
        raise TransferError("age is not installed (apt-get install -y age)")
    return run(["age", "-r", recipient], input_bytes=plaintext, timeout=600).stdout


def age_decrypt(identity: Path, ciphertext: bytes) -> bytes:
    if not shutil.which("age"):
        raise TransferError("age is not installed (apt-get install -y age)")
    if not identity.is_file():
        raise TransferError(f"age identity not found: {identity}")
    return run(["age", "-d", "-i", str(identity)], input_bytes=ciphertext,
               timeout=600).stdout


def age_keygen(identity: Path) -> str:
    """Create a one-time identity (0600) and return its public recipient."""
    if not shutil.which("age-keygen"):
        raise TransferError("age-keygen is not installed (apt-get install -y age)")
    identity.parent.mkdir(parents=True, exist_ok=True)
    if identity.exists():
        out = run(["age-keygen", "-y", str(identity)]).stdout.decode().strip()
    else:
        proc = run(["age-keygen", "-o", str(identity)])
        os.chmod(identity, 0o600)
        m = re.search(r"(age1[0-9a-z]{58})", proc.stderr.decode() + proc.stdout.decode())
        if not m:
            out = run(["age-keygen", "-y", str(identity)]).stdout.decode().strip()
        else:
            out = m.group(1)
    if not AGE_RECIPIENT_RE.match(out):
        raise TransferError("age-keygen did not return a valid recipient")
    return out


# ----------------------------------------------------------- preflight --
def git(project_path: Path, *args: str) -> str:
    proc = run(["git", "-C", str(project_path), *args], check=False, timeout=60)
    return proc.stdout.decode(errors="replace").strip() if proc.returncode == 0 else ""


def project_status(layout: Layout, name: str, cfg: dict) -> dict:
    path = layout.p(cfg.get("path", f"/srv/moory/repos/{name}"))
    info = {"name": name, "repo": cfg.get("repo", ""), "branch": cfg.get("branch", ""),
            "path": cfg.get("path", ""), "exists": (path / ".git").exists(),
            "dirty": [], "ahead": 0, "behind": 0, "stash": 0, "head": "",
            "unpushed_branches": []}
    if not info["exists"]:
        return info
    info["head"] = git(path, "rev-parse", "HEAD")
    porcelain = git(path, "status", "--porcelain=v1", "--untracked-files=all")
    info["dirty"] = [ln for ln in porcelain.splitlines() if ln.strip()][:200]
    counts = git(path, "rev-list", "--left-right", "--count", "HEAD...@{upstream}")
    if counts and len(counts.split()) == 2:
        info["ahead"], info["behind"] = (int(x) for x in counts.split())
    stash = git(path, "stash", "list")
    info["stash"] = len([ln for ln in stash.splitlines() if ln.strip()])
    branches = git(path, "for-each-ref", "--format=%(refname:short) %(upstream:short)",
                   "refs/heads")
    for line in branches.splitlines():
        parts = line.split()
        if len(parts) == 1:  # local branch with no upstream at all
            # Only a problem if it has commits not on any remote branch.
            unique = git(path, "rev-list", "--count", parts[0], "--not", "--remotes")
            if unique.isdigit() and int(unique) > 0:
                info["unpushed_branches"].append(parts[0])
    return info


def needs_attention(info: dict) -> bool:
    return bool(info["dirty"] or info["ahead"] or info["stash"]
                or info["unpushed_branches"])


def lab_info(layout: Layout) -> dict:
    unit = layout.p("etc/systemd/system/moory-lab-mcp.service")
    domain = ""
    if unit.is_file():
        m = re.search(r"--public-domain\s+(\S+)", unit.read_text(errors="replace"))
        domain = m.group(1) if m else ""
    enabled = any(layout.p(f"etc/moory-lab/{n}").is_file()
                  for n in ("api.token", "worker.key")) or unit.is_file()
    return {"enabled": bool(enabled), "domain": domain}


def fetch_timer_enabled(layout: Layout) -> bool:
    link = layout.p("etc/systemd/system/timers.target.wants/moory-fetch.timer")
    if link.exists() or link.is_symlink():
        return True
    if str(layout.prefix) == "/" and shutil.which("systemctl"):
        proc = run(["systemctl", "is-enabled", "moory-fetch.timer"], check=False)
        return proc.stdout.decode().strip() == "enabled"
    return False


def source_commit(layout: Layout) -> str:
    manifest = layout.p("etc/moory/install-manifest.json")
    if manifest.is_file():
        try:
            commit = json.loads(manifest.read_text()).get("source_commit") or ""
            if COMMIT_RE.match(commit):
                return commit
        except ValueError:
            pass
    env_commit = layout.install_env().get("MOORY_SOURCE_COMMIT", "")
    if COMMIT_RE.match(env_commit):
        return env_commit
    head = git(layout.p("opt/moory"), "rev-parse", "HEAD")
    return head if COMMIT_RE.match(head) else ""


def preflight(layout: Layout) -> dict:
    projects = [project_status(layout, n, c) for n, c in sorted(layout.projects().items())]
    env = layout.install_env()
    disk = shutil.disk_usage(str(layout.p("srv/moory")) if layout.p("srv/moory").exists()
                              else str(layout.prefix))
    return {
        "domain": env.get("MOORY_DOMAIN", ""),
        "https_port": int(env.get("MOORY_HTTPS_PORT") or 443),
        "port": int(env.get("MOORY_PORT") or 8787),
        "root": env.get("MOORY_ROOT", "/srv/moory"),
        "source_commit": source_commit(layout),
        "legacy_disabled": env.get("MOORY_LEGACY_TOKEN_DISABLED", "") in ("1", "true"),
        "fetch_timer_enabled": fetch_timer_enabled(layout),
        "lab": lab_info(layout),
        "projects": projects,
        "attention": [p["name"] for p in projects if needs_attention(p)],
        "disk_free_bytes": disk.free,
        "state": layout.transfer_state(),
    }


# -------------------------------------------------------------- bundle --
def prune_oauth(raw: bytes) -> bytes:
    """Drop short-lived OAuth state; keep clients, refresh, passkeys."""
    try:
        data = json.loads(raw)
    except ValueError:
        return raw
    if isinstance(data, dict):
        for key in ("codes", "access", "enrollment", "challenges"):
            if key in data:
                data[key] = {} if isinstance(data[key], dict) else []
        return (json.dumps(data) + "\n").encode()
    return raw


def collect_files(layout: Layout, *, allow_dirty: bool, include_lab: bool,
                  kind: str) -> tuple[dict[str, bytes], dict]:
    """Return {dest: bytes} plus manifest metadata (no file contents)."""
    report = preflight(layout)
    if report["attention"] and not allow_dirty:
        names = ", ".join(report["attention"])
        raise TransferError(
            f"projects with uncommitted/unpushed work: {names}. "
            "Commit+push them, or re-run with --allow-dirty to transfer "
            "the full clone (including dirty state) inside the bundle.")
    if not report["source_commit"]:
        raise TransferError("source commit is unknown; cannot pin the new "
                            "server to this exact version")
    files: dict[str, bytes] = {}
    modes: dict[str, int] = {}

    def add(dest: str, required: bool, mode: int, transform=None):
        path = layout.p(dest)
        if not path.is_file() or path.is_symlink():
            if required:
                raise TransferError(f"required file missing: {dest}")
            return
        data = path.read_bytes()
        files[dest] = transform(data) if transform else data
        modes[dest] = mode

    for dest, (required, mode) in STATIC_FILES.items():
        add(dest, required, mode,
            prune_oauth if dest.endswith("oauth.json") else None)
    # Deploy keys / ssh config for hardened projects (known_hosts rebuilt).
    ssh_dir = layout.root / ".ssh"
    if ssh_dir.is_dir():
        for entry in sorted(ssh_dir.iterdir()):
            if entry.is_file() and not entry.is_symlink() and entry.name != "known_hosts":
                dest = f"srv/moory/.ssh/{entry.name}"
                files[dest] = entry.read_bytes()
                modes[dest] = 0o600
    lab = report["lab"]
    if include_lab and lab["enabled"]:
        for dest, (required, mode) in LAB_FILES.items():
            if dest.endswith("queue.sqlite"):
                path = layout.p(dest)
                if path.is_file():
                    # Consistent snapshot even while the gateway is running.
                    with tempfile.TemporaryDirectory() as td:
                        snap = Path(td) / "queue.sqlite"
                        src = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
                        dst = sqlite3.connect(str(snap))
                        src.backup(dst)
                        dst.close(); src.close()
                        files[dest] = snap.read_bytes()
                        modes[dest] = mode
                continue
            add(dest, required, mode)
    # Dirty / unpushed clones travel whole; clean clones are recloned.
    transferred_repos = []
    for info in report["projects"]:
        if allow_dirty and needs_attention(info):
            base = layout.p(info["path"])
            count = 0
            for dirpath, dirnames, filenames in os.walk(base):
                dirnames[:] = [d for d in dirnames if d not in ("__pycache__",)]
                for name in filenames:
                    full = Path(dirpath) / name
                    if full.is_symlink() or not full.is_file():
                        continue
                    rel = full.relative_to(base)
                    dest = f"srv/moory/repos/{info['name']}/{rel.as_posix()}"
                    files[dest] = full.read_bytes()
                    modes[dest] = 0o600 if ".git" in rel.parts else 0o644
                    count += 1
            transferred_repos.append({"name": info["name"], "files": count})
    meta = {
        "schema": SCHEMA, "kind": kind, "created_at": int(time.time()),
        "source_commit": report["source_commit"], "domain": report["domain"],
        "https_port": report["https_port"], "port": report["port"],
        "root": report["root"], "legacy_disabled": report["legacy_disabled"],
        "fetch_timer_enabled": report["fetch_timer_enabled"],
        "lab": lab if include_lab else {"enabled": False, "domain": ""},
        "projects": [{k: p[k] for k in ("name", "repo", "branch", "path", "head")}
                     for p in report["projects"]],
        "transferred_repos": transferred_repos,
        "allow_dirty": allow_dirty, "excludes": EXCLUDES,
        "modes": modes,
    }
    return files, meta


def build_bundle(layout: Layout, *, epoch: int, allow_dirty: bool = False,
                 include_lab: bool = True, kind: str = "full") -> bytes:
    """Plaintext tar (manifest.json + payload/...) ready for age."""
    files, meta = collect_files(layout, allow_dirty=allow_dirty,
                                include_lab=include_lab, kind=kind)
    meta["epoch"] = epoch
    meta["files"] = [
        {"dest": dest, "sha256": sha256_bytes(data), "size": len(data),
         "mode": meta["modes"][dest]}
        for dest, data in sorted(files.items())]
    del meta["modes"]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        manifest = (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(manifest); info.mode = 0o600
        tar.addfile(info, io.BytesIO(manifest))
        for dest, data in sorted(files.items()):
            info = tarfile.TarInfo(f"payload/{dest}")
            info.size = len(data)
            info.mode = next(f["mode"] for f in meta["files"] if f["dest"] == dest)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def parse_bundle(plaintext: bytes) -> tuple[dict, dict[str, bytes]]:
    """Verify manifest + every checksum; return (manifest, {dest: bytes})."""
    try:
        tar = tarfile.open(fileobj=io.BytesIO(plaintext), mode="r:gz")
        members = tar.getmembers()
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise TransferError(f"bundle is not a readable archive: {exc}") from exc
    payload: dict[str, bytes] = {}
    manifest = None
    for member in members:
        name = member.name
        if member.issym() or member.islnk() or not member.isfile():
            raise TransferError(f"bundle contains a non-regular entry: {name}")
        if name.startswith("/") or ".." in Path(name).parts:
            raise TransferError(f"bundle contains an unsafe path: {name}")
        extracted = tar.extractfile(member)
        if extracted is None:
            raise TransferError(f"bundle entry is unreadable: {name}")
        try:
            data = extracted.read()
        except (OSError, EOFError) as exc:
            raise TransferError(f"bundle entry is corrupt: {name}") from exc
        if name == "manifest.json":
            try:
                manifest = json.loads(data)
            except ValueError as exc:
                raise TransferError("bundle manifest is not valid JSON") from exc
        elif name.startswith("payload/"):
            payload[name[len("payload/"):]] = data
        else:
            raise TransferError(f"bundle contains an unexpected entry: {name}")
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        raise TransferError("bundle manifest schema is missing or unsupported")
    if not COMMIT_RE.match(manifest.get("source_commit", "")):
        raise TransferError("bundle manifest has no pinned source commit")
    listed = {f["dest"]: f for f in manifest.get("files", [])}
    if set(listed) != set(payload):
        raise TransferError("bundle payload does not match its manifest file list")
    for dest, entry in listed.items():
        data = payload[dest]
        if len(data) != entry["size"] or sha256_bytes(data) != entry["sha256"]:
            raise TransferError(f"checksum mismatch for {dest}; bundle is corrupt")
        if dest.startswith("/") or ".." in Path(dest).parts:
            raise TransferError(f"unsafe destination in manifest: {dest}")
    for required in ("etc/moory/install.env", "srv/moory/config/projects.json"):
        if required not in payload:
            raise TransferError(f"bundle is missing required file: {required}")
    try:
        json.loads(payload["srv/moory/config/projects.json"])
    except ValueError as exc:
        raise TransferError("bundle projects.json is not valid JSON") from exc
    return manifest, payload


def apply_bundle(layout: Layout, manifest: dict, payload: dict[str, bytes],
                 *, state: str = "staging") -> None:
    """Write verified payload to disk with recorded modes.

    Ownership is restored when running as root on a real layout; in a
    prefixed sandbox (tests) modes alone are applied.
    """
    current = layout.transfer_state()
    if current.get("epoch", 0) > manifest["epoch"]:
        raise TransferError(
            f"bundle epoch {manifest['epoch']} is older than this server's "
            f"epoch {current.get('epoch')}; refusing to roll state backwards")
    if manifest.get("new_domain"):
        # Same-domain keeps passkey/OAuth alive; a new domain cannot:
        # RP ID and token resource are the hostname.  Rewrite endpoint
        # config here; finish() prints the reconnect checklist.
        nd = manifest["new_domain"]
        payload = dict(payload)
        env_text = payload["etc/moory/install.env"].decode()
        env_text = re.sub(r"^MOORY_DOMAIN=.*$", f"MOORY_DOMAIN={nd}",
                          env_text, flags=re.M)
        port = manifest.get("https_port", 443)
        public = f"https://{nd}" + ("" if port == 443 else f":{port}")
        if re.search(r"^MOORY_PUBLIC_URL=", env_text, re.M):
            env_text = re.sub(r"^MOORY_PUBLIC_URL=.*$",
                              f"MOORY_PUBLIC_URL={public}", env_text, flags=re.M)
        else:
            env_text += f"MOORY_PUBLIC_URL={public}\n"
        payload["etc/moory/install.env"] = env_text.encode()
        if "etc/moory/domain" in payload:
            payload["etc/moory/domain"] = (nd + "\n").encode()
    modes = {f["dest"]: f["mode"] for f in manifest["files"]}
    for dest, data in sorted(payload.items()):
        target = layout.p(dest)
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_symlink():
            target.unlink()
        tmp = target.with_name(target.name + ".transfer-tmp")
        tmp.write_bytes(data)
        os.chmod(tmp, modes.get(dest, 0o600))
        tmp.replace(target)
    # Directory modes from the audit: state 750, config root:moory 750,
    # .ssh 700.  Best-effort in sandboxes.
    for dest, mode in (("srv/moory/state", 0o750), ("srv/moory/config", 0o750),
                       ("srv/moory/.ssh", 0o700), ("etc/moory", 0o750),
                       ("etc/moory-lab", 0o700),
                       ("var/lib/moory-lab", 0o2770)):
        path = layout.p(dest)
        if path.is_dir():
            os.chmod(path, mode)
    if os.geteuid() == 0 and str(layout.prefix) == "/":
        _restore_owners(layout, payload)
    layout.write_transfer_state({
        "epoch": manifest["epoch"], "state": state,
        "source_commit": manifest["source_commit"],
        "domain": manifest.get("new_domain") or manifest.get("domain", ""),
        "original_domain": manifest.get("domain", ""),
        "new_domain": manifest.get("new_domain", ""),
        "kind": manifest.get("kind"),
        "applied_at": int(time.time()),
        "fetch_timer_enabled": manifest.get("fetch_timer_enabled", False),
        "lab": manifest.get("lab", {"enabled": False}),
    })


def _restore_owners(layout: Layout, payload: dict[str, bytes]) -> None:
    import grp
    import pwd
    def uid(name):
        try:
            return pwd.getpwnam(name).pw_uid, pwd.getpwnam(name).pw_gid
        except KeyError:
            return None
    moory = uid("moory")
    lab_api = uid("moory-lab-api")
    # The lab group may exist before its users do (or vice versa).
    # If neither exists yet, install-lab.sh repairs the queue after
    # creating them; never leave it root:root for the services.
    lab_gid = lab_api[1] if lab_api else None
    if lab_gid is None:
        try:
            lab_gid = grp.getgrnam("moory-lab").gr_gid
        except KeyError:
            lab_gid = None
    for dest in payload:
        target = layout.p(dest)
        try:
            if dest.startswith("srv/moory/state/") or dest.startswith("srv/moory/logs/") \
                    or dest.startswith("srv/moory/.ssh/") or dest.startswith("srv/moory/repos/"):
                if moory:
                    os.chown(target, *moory)
            elif dest.startswith("srv/moory/config/") or dest.startswith("etc/moory/"):
                if moory:
                    os.chown(target, 0, moory[1])
            elif dest.startswith("var/lib/moory-lab/"):
                if lab_gid is not None:
                    os.chown(target, 0, lab_gid)
        except OSError:
            pass
    # Restored (dirty) clones arrive as payload files, but their
    # directories were created by root during apply, so file-only
    # chown left root-owned directories behind and Git then refused
    # to work as moory ("dubious ownership"). Repair the whole repos
    # tree, directories included, whenever the moory user exists.
    if moory:
        for repos in {layout.p("srv/moory/repos"), layout.root / "repos"}:
            if repos.is_dir() and not repos.is_symlink():
                _chown_tree(repos, moory[0], moory[1])
    if lab_gid is not None:
        lab_dir = layout.p("var/lib/moory-lab")
        if lab_dir.is_dir() and not lab_dir.is_symlink():
            try:
                os.chown(lab_dir, 0, lab_gid)
                os.chmod(lab_dir, 0o2770)
                for suffix in ("", "-wal", "-shm"):
                    queue = lab_dir / f"queue.sqlite{suffix}"
                    if queue.is_file() and not queue.is_symlink():
                        os.chown(queue, 0, lab_gid)
                        os.chmod(queue, 0o660)
            except OSError:
                pass


def _chown_tree(root: Path, uid: int, gid: int) -> None:
    """Recursively chown a tree without following symlinks.

    Only entries whose owner/group actually differ are touched, so a
    healthy large clone costs one stat per entry, not a rewrite.
    Symlinks are chowned themselves (lchown), never their target, so
    a link inside a repo cannot redirect ownership outside it.
    """
    def fix(path: Path) -> None:
        try:
            st = path.lstat()
        except OSError:
            return
        if st.st_uid != uid or st.st_gid != gid:
            os.chown(path, uid, gid, follow_symlinks=False)
    fix(root)
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            fix(Path(dirpath) / name)


def repair_and_verify_repos(layout: Layout) -> list[str]:
    """Repair repos ownership, then prove Git works for every project.

    Regression: transfer cloned clean projects as root, so every repo
    under /srv/moory/repos stayed root-owned and Moory (running as
    moory) could not use Git at all after a "successful" transfer.
    Now ownership is repaired after clone/restore and each registered
    project's Git health is checked as the moory user before success
    is declared; any failure is a loud TransferError, never a false
    success. In a prefixed sandbox (tests) chown/runuser are skipped
    and Git is checked directly.
    """
    real = str(layout.prefix) == "/" and os.geteuid() == 0
    repos = layout.root / "repos"
    if real:
        import pwd
        try:
            entry = pwd.getpwnam("moory")
        except KeyError:
            raise TransferError(
                "the moory user does not exist, so repository "
                "ownership cannot be repaired; transfer is not "
                "complete") from None
        if repos.is_symlink():
            raise TransferError(f"unsafe repositories path: {repos}")
        repos.mkdir(parents=True, exist_ok=True)
        try:
            _chown_tree(repos, entry.pw_uid, entry.pw_gid)
        except OSError as exc:
            raise TransferError(
                f"could not repair repository ownership under "
                f"{repos}: {exc}") from exc
    projects = layout.projects()
    failures = []
    for name, cfg in sorted(projects.items()):
        if not isinstance(cfg, dict):
            failures.append(f"{name}: invalid registry entry")
            continue
        path = layout.p(cfg.get("path") or f"/srv/moory/repos/{name}")
        if not (path / ".git").exists():
            failures.append(f"{name}: no Git repository at {path}")
            continue
        env = dict(os.environ, HOME=str(layout.root),
                   GIT_TERMINAL_PROMPT="0")
        for args in (["rev-parse", "--verify", "HEAD"],
                     ["status", "--porcelain=v1"]):
            cmd = ["git", "-C", str(path), *args]
            if real and shutil.which("runuser"):
                cmd = ["runuser", "-u", "moory", "--", *cmd]
            try:
                proc = subprocess.run(cmd, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, timeout=120)
            except (OSError, subprocess.TimeoutExpired) as exc:
                failures.append(f"{name}: git {args[0]} could not run: {exc}")
                break
            if proc.returncode != 0:
                detail = proc.stderr.decode(
                    errors="replace").strip()[-300:]
                failures.append(
                    f"{name}: git {args[0]} failed as moory"
                    + (f": {detail}" if detail else ""))
                break
    if failures:
        raise TransferError(
            "repository Git health check failed; transfer is not "
            "complete: " + "; ".join(failures))
    return sorted(projects)


def export_bundle(layout: Layout, recipient: str, out: Path, *, epoch: int,
                  allow_dirty: bool = False, include_lab: bool = True,
                  kind: str = "full") -> dict:
    plaintext = build_bundle(layout, epoch=epoch, allow_dirty=allow_dirty,
                             include_lab=include_lab, kind=kind)
    ciphertext = age_encrypt(recipient, plaintext)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_bytes(ciphertext)
    os.chmod(tmp, 0o600)
    tmp.replace(out)
    manifest, _ = parse_bundle(plaintext)
    return {"out": str(out), "bytes": len(ciphertext), "epoch": epoch,
            "files": len(manifest["files"]), "source_commit": manifest["source_commit"]}


def verify_bundle(identity: Path, bundle: Path) -> tuple[dict, dict[str, bytes]]:
    """Trial decryption + full checksum verification, writing nothing."""
    return parse_bundle(age_decrypt(identity, bundle.read_bytes()))


# ------------------------------------------------- one-time link (PR3) --
# Owner flow: menu "Transfer" -> short one-time bootstrap link -> one
# command on the new server.  The old server serves the link through its
# existing Caddy site (no new firewall port): a temporary handle_path
# route proxies /t/* to a loopback daemon that only lives
# for the session.  The token is stored hashed, expires in 30 minutes,
# binds to the first age recipient that says hello, and dies after use.
import hashlib as _hashlib
import hmac as _hmac
import secrets as _secrets
import threading as _threading
import urllib.request as _urlreq
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TRANSFER_PORT = 8799
SESSION_TTL = 1800
BOUND_SESSION_TTL = 7200  # after binding: staged install/clones may
# legitimately take longer than the 30-minute link window; only the
# bound recipient + token can use the extension.
MAX_FAILED_ATTEMPTS = 20
TTL_RECOMMENDED = 60
TTL_MAX_OK = 300


def _is_global_unicast(ip) -> bool:
    """is_global alone accepts multicast, scoped, and embedded
    non-global forms (IPv4-mapped CGNAT, NAT64-embedded private),
    none of which can ever be a reachable unicast endpoint."""
    import ipaddress
    if ip.is_multicast or getattr(ip, "scope_id", None):
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        return mapped.is_global and not mapped.is_multicast
    if ip in ipaddress.ip_network("64:ff9b::/96"):
        embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        return embedded.is_global and not embedded.is_multicast
    # is_global also accepts deprecated/embedded/special forms that
    # are never a reachable public endpoint: IPv4-compatible
    # (::a00:1), IPv4-translated (::ffff:0:a00:1), site-local
    # (fec0::/10), documentation (3fff::/20), SRv6 SIDs (5f00::/16)
    # and ORCHIDv2 (2001:20::/28).
    if ip.version == 6 and any(ip in ipaddress.ip_network(net) for net in (
            "::/96", "::ffff:0:0:0/96", "fec0::/10", "3fff::/20",
            "5f00::/16", "2001:20::/28")):
        return False
    return ip.is_global


def _global_ip(value: str) -> str:
    import ipaddress
    try:
        ip = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return ""
    return str(ip) if _is_global_unicast(ip) else ""


def _explicit_ip(value: str) -> str:
    """Operator-supplied MOORY_PUBLIC_IP.

    is_global rejects documentation ranges (203.0.113.0/24,
    2001:db8::/32) that operators legitimately use in staging and
    tests, which silently fell through to an echo service and could
    pin the bootstrap to a different address than configured. The
    TLS hostname + certificate pin still protect the token, so an
    explicit address may be global or documentation space only.
    (Checking is_private instead let CGNAT 100.64.0.0/10 through:
    it is neither private nor global in ipaddress.)
    """
    import ipaddress
    try:
        ip = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return ""
    if getattr(ip, "scope_id", None) or ip.is_multicast:
        return ""
    if _is_global_unicast(ip):
        return str(ip)
    nets = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
            "2001:db8::/32", "3fff::/20")
    if any(ip in ipaddress.ip_network(n) for n in nets):
        return str(ip)
    return ""


def detect_public_ip(layout: Layout | None = None) -> str:
    """This server's public IP, independent of the domain's DNS record.

    The bootstrap must reach the source even if the owner already moved
    DNS to the new server, so the domain record is never consulted here.
    An explicit MOORY_PUBLIC_IP wins; otherwise an external echo service
    (correct behind NAT) and then local global interface addresses.
    A wrong answer cannot leak the token: TLS hostname + certificate
    pinning below fail before anything secret is sent.
    """
    explicit = os.environ.get("MOORY_PUBLIC_IP", "")
    if layout is not None:
        explicit = explicit or layout.install_env().get("MOORY_PUBLIC_IP", "")
    if explicit.strip():
        # A configured but invalid address must fail loudly, never
        # silently fall through to an echo service: the bootstrap
        # would pin to a different address than the operator set.
        found = _explicit_ip(explicit)
        if not found:
            raise TransferError(
                "MOORY_PUBLIC_IP is set but is not a global or "
                f"documentation IP address: {explicit.strip()!r}. "
                "Fix it or unset it, then retry.")
        return found
    if layout is not None and str(layout.prefix) != "/":
        return ""
    for url in ("https://api4.ipify.org", "https://api.ipify.org",
                "https://icanhazip.com"):
        try:
            req = _urlreq.Request(url, headers={"User-Agent": "moory-transfer"})
            with _urlreq.urlopen(req, timeout=8) as resp:
                found = _global_ip(resp.read(128).decode(errors="replace"))
            if found:
                return found
        except Exception:
            continue
    if shutil.which("ip"):
        proc = run(["ip", "-j", "addr"], check=False, timeout=15)
        try:
            for iface in json.loads(proc.stdout.decode(errors="replace")):
                for addr in iface.get("addr_info", []):
                    found = _global_ip(addr.get("local", ""))
                    if found:
                        return found
        except ValueError:
            pass
    return ""


def cert_pins(domain: str, https_port: int) -> dict:
    """Fingerprint + SPKI pin of the certificate Caddy serves locally.

    Connecting to the source IP with SNI/verification for the domain
    already proves the peer holds the domain certificate; the pin in
    the bootstrap command additionally proves it is this server's
    current key, not a freshly issued one elsewhere.
    """
    import base64
    import socket
    import ssl
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection(("127.0.0.1", https_port), timeout=10) as raw:
            with ctx.wrap_socket(raw, server_hostname=domain) as tls:
                der = tls.getpeercert(binary_form=True)
    except Exception:
        return {}
    if not der:
        return {}
    pins = {"cert_pin": _hashlib.sha256(der).hexdigest(), "spki_pin": ""}
    if shutil.which("openssl"):
        try:
            pem = ssl.DER_cert_to_PEM_cert(der).encode()
            pub = run(["openssl", "x509", "-pubkey", "-noout"],
                      input_bytes=pem, timeout=15).stdout
            spki = run(["openssl", "pkey", "-pubin", "-outform", "der"],
                       input_bytes=pub, timeout=15).stdout
            if spki:
                pins["spki_pin"] = base64.b64encode(
                    _hashlib.sha256(spki).digest()).decode()
        except Exception:
            pass
    return pins


def bootstrap_command(domain: str, https_port: int, token: str,
                      source_ip: str = "", spki_pin: str = "") -> str:
    """Shortest safe one-liner: short /t/ path, no needless quotes, and
    a $d variable when the domain is long enough to repeat profitably.
    Security is unchanged: direct source IP (--resolve, DNS bypassed),
    SPKI pin when available, one-time token in the path."""
    authority = domain if https_port == 443 else f"{domain}:{https_port}"
    link = f"https://{authority}{TRANSFER_ROUTE}/{token}"
    if not source_ip:
        return f"curl -fsSL {link}|sudo bash"
    addr = f"[{source_ip}]" if ":" in source_ip else source_ip
    pin = ""
    if spki_pin:
        value = f"sha256//{spki_pin}"
        if not re.fullmatch(r"[A-Za-z0-9+/=]+", value):
            value = "'" + value.replace("'", "'\\''") + "'"
        pin = f" --pinnedpubkey {value}"
    resolve = f"{domain}:{https_port}:{addr}"
    if ":" in source_ip:  # brackets are shell globs; quote them
        resolve = f"'{resolve}'"
    direct = f"curl -fsSL --resolve {resolve}{pin} {link}|sudo bash"
    suffix = "" if https_port == 443 else f":{https_port}"
    short_resolve = f"$d:{https_port}:{addr}"
    if ":" in source_ip:
        short_resolve = f'"{short_resolve}"'
    short = (f"d={domain};curl -fsSL --resolve {short_resolve}{pin} "
             f"https://$d{suffix}{TRANSFER_ROUTE}/{token}|sudo bash")
    return min(direct, short, key=len)


def parse_dns_ttls(data: bytes) -> list[int]:
    """TTLs of answer records in a DNS response (compression-safe)."""
    if len(data) < 12:
        return []
    qd = int.from_bytes(data[4:6], "big")
    an = int.from_bytes(data[6:8], "big")
    pos = 12

    def skip_name(p: int) -> int:
        while p < len(data):
            size = data[p]
            if size == 0:
                return p + 1
            if size & 0xC0 == 0xC0:
                return p + 2
            p += size + 1
        return p

    for _ in range(qd):
        pos = skip_name(pos) + 4
    ttls = []
    for _ in range(an):
        pos = skip_name(pos)
        if pos + 10 > len(data):
            break
        ttls.append(int.from_bytes(data[pos + 4:pos + 8], "big"))
        pos += 10 + int.from_bytes(data[pos + 8:pos + 10], "big")
    return ttls


def dns_ttl(domain: str) -> int | None:
    """Remaining TTL of the domain's A/AAAA records, or None if unknown.

    A plain DNS query (no dig dependency) to the system resolver, then
    1.1.1.1.  Remaining TTL is what matters: it bounds how long the
    final DNS change can take to be seen everywhere.
    """
    import socket
    resolvers = []
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            if line.startswith("nameserver") and len(line.split()) > 1:
                resolvers.append(line.split()[1])
    except OSError:
        pass
    resolvers.append("1.1.1.1")
    ttls: list[int] = []
    for qtype in (1, 28):  # A, AAAA
        query = _secrets.token_bytes(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        for label in domain.rstrip(".").split("."):
            query += bytes([len(label)]) + label.encode()
        query += b"\x00" + qtype.to_bytes(2, "big") + b"\x00\x01"
        for resolver in resolvers:
            try:
                family = socket.AF_INET6 if ":" in resolver else socket.AF_INET
                with socket.socket(family, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(4)
                    sock.sendto(query, (resolver, 53))
                    data, _ = sock.recvfrom(4096)
                ttls += parse_dns_ttls(data)
                break
            except OSError:
                continue
    return min(ttls) if ttls else None


def ttl_gate(domain: str, *, interactive: bool = False,
             accept_high_ttl: bool = False, ttl_value: int | None = None,
             input_fn=input, print_fn=print) -> bool:
    """Guide the owner through DNS order before a link is created.

    Returns True when link creation may proceed.  A high TTL needs a
    conscious confirmation (interactive) or --accept-high-ttl; an
    unknown TTL only warns, because the IP-pinned bootstrap no longer
    depends on DNS at all -- TTL now only bounds final cutover time.
    """
    ttl = dns_ttl(domain) if ttl_value is None else ttl_value
    if ttl is None:
        print_fn(_warn("⚠ TTL unknown; continuing. "
                       "Set TTL to 60s if you can."))
        print_fn(_info("Do not change the IP yet; "
                       "the new server will say when."))
        return True
    if ttl <= TTL_MAX_OK:
        print_fn(_ok(f"✓ TTL {ttl}s — good for transfer."))
        print_fn(_info("Do not change the IP yet; "
                       "the new server will say when."))
        return True
    print_fn(_warn(f"⚠ TTL is {ttl}s; the final DNS change may take "
                   "that long.\n"
                   "  Set only the TTL to 60s in your DNS panel.\n"
                   "  Do not change the IP yet; the new server will "
                   "say exactly when.\n"
                   "  Then choose the transfer option again."))
    if accept_high_ttl:
        print_fn(_info("Continuing with --accept-high-ttl."))
        return True
    if interactive:
        choice = input_fn("Continue with this high TTL? [y/N]: ").strip().lower()
        return choice in ("y", "yes")
    return False


def _token_hash(token: str) -> str:
    return _hashlib.sha256(token.encode()).hexdigest()


def create_session(layout: Layout, *, allow_dirty: bool = False,
                   include_lab: bool = True, new_domain: str = "",
                   ttl: int = SESSION_TTL, source_ip: str | None = None,
                   spki_pin: str | None = None,
                   cert_pin: str | None = None) -> dict:
    ensure_age(layout)
    report = preflight(layout)
    if not report["domain"]:
        raise TransferError("no public domain is configured; configure the "
                            "domain/HTTPS first so the new server can reach "
                            "this one through the existing Caddy site")
    if report["attention"] and not allow_dirty:
        raise TransferError(
            "projects with uncommitted/unpushed work: "
            + ", ".join(report["attention"])
            + ". Commit+push, or choose the conscious allow-dirty option.")
    if new_domain and not (DOMAIN_RE.match(new_domain) and "." in new_domain):
        raise TransferError(f"invalid new domain: {new_domain}")
    state = layout.transfer_state()
    if state.get("state") == "fenced":
        raise TransferError("this server is fenced (already transferred away); "
                            "roll back first if that was a mistake")
    # IP-pinned endpoint: the bootstrap connects to this server's IP
    # (SNI + hostname verification for the domain, certificate pinned
    # in the command), so moving DNS early cannot break the transfer;
    # only MCP/AI access drops until cutover.  Detection is skipped
    # under a test prefix unless values are injected.
    if source_ip is None:
        source_ip = detect_public_ip(layout)
    if source_ip and (spki_pin is None or cert_pin is None):
        pins = cert_pins(report["domain"], report["https_port"])
        spki_pin = pins.get("spki_pin", "") if spki_pin is None else spki_pin
        cert_pin = pins.get("cert_pin", "") if cert_pin is None else cert_pin
    spki_pin = spki_pin or ""
    cert_pin = cert_pin or ""
    # 144 bits: still far beyond guessing in 30 minutes, 19 chars shorter.
    token = _secrets.token_urlsafe(18)
    session = {
        "token_hash": _token_hash(token),
        "epoch": int(state.get("epoch", 0)) + 1,
        "created_at": int(time.time()), "expires_at": int(time.time()) + ttl,
        "allow_dirty": allow_dirty, "include_lab": include_lab,
        "new_domain": new_domain, "bound_recipient": None,
        "state": "awaiting", "failed_attempts": 0,
        "source_commit": report["source_commit"], "domain": report["domain"],
        "https_port": report["https_port"],
        "source_ip": source_ip, "spki_pin": spki_pin,
        "cert_pin": cert_pin,
    }
    layout.session_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = layout.session_file.with_suffix(".tmp")
    tmp.write_text(json.dumps(session, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    tmp.replace(layout.session_file)
    authority = report["domain"]
    if report["https_port"] != 443:
        authority += f":{report['https_port']}"
    link = f"https://{authority}{TRANSFER_ROUTE}/{token}"
    command = bootstrap_command(report["domain"], report["https_port"],
                                token, source_ip, spki_pin)
    return {"link": link, "command": command,
            "domain": report["domain"],
            "https_port": report["https_port"],
            "source_ip": source_ip, "ip_pinned": bool(source_ip and spki_pin),
            "epoch": session["epoch"], "expires_at": session["expires_at"],
            "attention": report["attention"], "lab": report["lab"],
            "projects": [p["name"] for p in report["projects"]]}


def load_session(layout: Layout) -> dict:
    if not layout.session_file.is_file():
        raise TransferError("no transfer session; create a link first")
    return json.loads(layout.session_file.read_text())


def save_session(layout: Layout, session: dict) -> None:
    tmp = layout.session_file.with_suffix(".tmp")
    tmp.write_text(json.dumps(session, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    tmp.replace(layout.session_file)


def check_session(layout: Layout, token: str, recipient: str | None = None) -> dict:
    session = load_session(layout)
    if session.get("state") == "fenced":
        raise TransferError("this transfer link was already used and the "
                            "old server is fenced; do not run it again")
    if int(time.time()) > session["expires_at"]:
        raise TransferError("transfer link expired; create a new one from the menu")
    if not _hmac.compare_digest(_token_hash(token), session["token_hash"]):
        session["failed_attempts"] = session.get("failed_attempts", 0) + 1
        if session["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
            layout.session_file.unlink(missing_ok=True)
            raise TransferError("too many failed attempts; session destroyed")
        save_session(layout, session)
        raise TransferError("invalid transfer token")
    if recipient is not None:
        if not AGE_RECIPIENT_RE.match(recipient):
            raise TransferError("invalid age recipient")
        bound = session.get("bound_recipient")
        if bound and bound != recipient:
            raise TransferError("transfer link is already bound to another "
                                "new server; create a new link if that was not you")
        if not bound:
            session["bound_recipient"] = recipient
            session["state"] = "bound"
            session["expires_at"] = max(
                int(session["expires_at"]),
                int(time.time()) + BOUND_SESSION_TTL)
            save_session(layout, session)
    return session


# Destination preflight, embedded verbatim into the bootstrap script so it
# runs on the new server BEFORE apt installs prerequisites, before the
# pinned checkout and before any bundle is requested (the one-time link
# is not consumed by a failed preflight; fix the problem and rerun the
# same command).  Messages are simple English for the operator.  External
# port reachability is proven for real: the destination briefly listens
# on the port and the source server connects back to the destination's
# public IP and verifies a one-time nonce, so a closed provider
# firewall/security group is caught here, not after the DNS change.
DEST_PREFLIGHT_PY = r'''
import email.utils, hashlib, http.client, json, os, platform, secrets
import shutil, socket, ssl, subprocess, sys, threading, time
import urllib.error, urllib.parse, urllib.request

FAILURES = []
def ok(msg): print("  ✓ " + msg, flush=True)
def bad(msg):
    FAILURES.append(msg); print("  ✗ " + msg, flush=True)
def note(msg): print("  • " + msg, flush=True)

def parse_os_release(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out

def parse_meminfo(text):
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            try: out[parts[0][:-1]] = int(parts[1]) * 1024
            except ValueError: pass
    return out

def port_free(port):
    for family, addr in ((socket.AF_INET6, ("::", port)),
                         (socket.AF_INET, ("0.0.0.0", port))):
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
        except OSError:
            continue
        try:
            # REUSEADDR: a TIME_WAIT left by our own external probe must
            # not look like a busy port; a live listener still blocks.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            sock.bind(addr); sock.close(); return True
        except OSError:
            sock.close()
    return False

def port_holders(port, runner=None):
    """Program names listening on a TCP port (via ss), [] when none or
    unknown -- only used to name the blocker in the failure message."""
    import re as _re
    runner = runner or (lambda argv: subprocess.run(
        argv, capture_output=True, text=True, timeout=15))
    try:
        proc = runner(["ss", "-H", "-lntp", f"sport = :{port}"])
    except (OSError, subprocess.TimeoutExpired):
        return []
    out = proc.stdout if isinstance(proc.stdout, str) else \
        (proc.stdout or b"").decode(errors="replace")
    names = sorted(set(_re.findall(r'users:\(\("([^"]+)"', out)))
    if out.strip() and not names:
        return ["unknown program"]
    return names

def ufw_allows(status_text, port):
    if "Status: active" not in status_text:
        return None  # ufw not enforcing; nothing to prove here
    for line in status_text.splitlines():
        low = line.lower()
        if "allow" not in low:
            continue
        if f"{port}/tcp" in low or f"{port} " in low or low.startswith(f"{port}"):
            return True
        if port in (80, 443) and ("apache full" in low or "nginx full" in low):
            return True
    return False

def iptables_allows(rules_text, port):
    policy_drop = "-P INPUT DROP" in rules_text or "-P INPUT REJECT" in rules_text
    if not policy_drop:
        return None
    for line in rules_text.splitlines():
        if "--dport" in line and f"--dport {port}" in line and "-j ACCEPT" in line:
            return True
    return False

def clock_skew_seconds(date_header, now):
    try:
        dt = email.utils.parsedate_to_datetime(date_header)
    except (TypeError, ValueError):
        return None
    return abs(dt.timestamp() - now)

def pinned_request(server, path, method="GET", body=None, timeout=25):
    """HTTPS to the source IP with SNI/hostname check for the domain
    and the certificate fingerprint pinned in the bootstrap command.
    DNS is never consulted, so an early DNS move cannot break this;
    the token is only sent after the pin matches.  Returns
    (status, headers, body_bytes)."""
    source_ip = os.environ.get("MOORY_SOURCE_IP", "")
    cert_pin = os.environ.get("MOORY_CERT_PIN", "")
    parsed = urllib.parse.urlsplit(server)
    host = parsed.hostname or ""
    port = parsed.port or 443
    ctx = ssl.create_default_context()
    raw = socket.create_connection((source_ip, port), timeout=timeout)
    try:
        tls = ctx.wrap_socket(raw, server_hostname=host)
    except Exception:
        raw.close(); raise
    der = tls.getpeercert(binary_form=True) or b""
    if cert_pin and hashlib.sha256(der).hexdigest() != cert_pin:
        tls.close()
        raise ssl.SSLError("source certificate pin mismatch; "
                           "create a fresh transfer link")
    conn = http.client.HTTPSConnection(host, port, timeout=timeout,
                                       context=ctx)
    conn.sock = tls
    try:
        headers = {"User-Agent": "moory-transfer-preflight",
                   "Host": host if port == 443 else f"{host}:{port}"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.headers, resp.read()
    finally:
        conn.close()

def https_reachable(url, timeout=10, pinned=False):
    """(reachable, date_header, error). Any HTTP status proves reachability."""
    if pinned and os.environ.get("MOORY_SOURCE_IP"):
        try:
            status, headers, _ = pinned_request(url, "/", method="HEAD",
                                                timeout=timeout)
            return True, headers.get("Date"), ""
        except Exception as exc:
            return False, None, f"{type(exc).__name__}: {exc}"
    req = urllib.request.Request(url, method="HEAD",
                                 headers={"User-Agent": "moory-transfer-preflight"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return True, resp.headers.get("Date"), ""
    except urllib.error.HTTPError as exc:
        return True, exc.headers.get("Date") if exc.headers else None, ""
    except Exception as exc:
        return False, None, f"{type(exc).__name__}: {exc}"

def external_port_probe(server, token, port, timeout=25):
    """Listen briefly; ask the source server to connect back + nonce."""
    nonce = secrets.token_hex(16)
    listener = None
    for family, addr in ((socket.AF_INET6, ("::", port)),
                         (socket.AF_INET, ("0.0.0.0", port))):
        try:
            listener = socket.socket(family, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            listener.bind(addr); listener.listen(1); break
        except OSError:
            if listener: listener.close()
            listener = None
    if listener is None:
        return False, "could not open port for test"
    listener.settimeout(timeout)
    def serve():
        try:
            conn, _ = listener.accept()
            with conn:
                conn.sendall((nonce + "\n").encode())
        except OSError:
            pass
    thread = threading.Thread(target=serve, daemon=True); thread.start()
    try:
        body = json.dumps({"token": token, "port": port,
                           "nonce": nonce}).encode()
        if os.environ.get("MOORY_SOURCE_IP"):
            _, _, data = pinned_request(server, "/t/port-check",
                                        method="POST", body=body,
                                        timeout=timeout)
            result = json.loads(data or b"{}")
        else:
            req = urllib.request.Request(
                server.rstrip("/") + "/t/port-check", data=body,
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                result = json.loads(resp.read() or b"{}")
        return bool(result.get("ok")), ""
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        listener.close(); thread.join(timeout=2)

def run_cmd(argv, timeout=15):
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout)
        return proc.returncode, proc.stdout + proc.stderr
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""

def main(argv):
    server, https_port = argv[1], int(argv[2])
    token = os.environ.get("MOORY_TRANSFER_TOKEN", "")
    ports = sorted({80, 443, https_port})
    print("Checking the new server (before install/transfer):", flush=True)
    if os.geteuid() == 0:
        ok("running as root")
    else:
        bad("not run with sudo; run the command with sudo")
    try:
        osr = parse_os_release(open("/etc/os-release").read())
    except OSError:
        osr = {}
    supported = {("ubuntu", "22.04"), ("ubuntu", "24.04"),
                 ("debian", "12"), ("debian", "13")}
    if (osr.get("ID"), osr.get("VERSION_ID")) in supported:
        ok(osr.get("PRETTY_NAME", "supported operating system"))
    else:
        bad("only Ubuntu 22.04/24.04 and Debian 12/13 are supported; "
            f"this server is {osr.get('PRETTY_NAME', 'unknown')}")
    if platform.machine() in ("x86_64", "aarch64"):
        ok(f"CPU architecture supported ({platform.machine()})")
    else:
        bad(f"CPU architecture not supported ({platform.machine()})")
    if os.path.isdir("/run/systemd/system"):
        ok("systemd is active")
    else:
        bad("systemd is not active; boot with systemd")
    free = shutil.disk_usage("/").free
    if free >= 5 * 1024 ** 3:
        ok(f"free disk OK ({free // 1024 ** 3} GB)")
    else:
        bad(f"free disk low ({free // 1024 ** 2} MB); "
            "at least 5 GB free is required")
    try:
        mem = parse_meminfo(open("/proc/meminfo").read())
    except OSError:
        mem = {}
    total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
    if total >= 800 * 1024 ** 2 and avail >= 256 * 1024 ** 2:
        ok(f"RAM OK (total {total // 1024 ** 2} MB, "
           f"available {avail // 1024 ** 2} MB)")
    else:
        bad(f"RAM low (total {total // 1024 ** 2} MB, "
            f"available {avail // 1024 ** 2} MB); at least 1 GB required")
    if os.path.isfile("/etc/moory/install.env"):
        note("Moory was already installed here; if this is not a retry, "
             "use a fresh server")
    for port in ports:
        if port_free(port):
            ok(f"port {port} is free on this server")
        else:
            holders = ", ".join(port_holders(port)) or "unknown program"
            bad(f"port {port} is in use by {holders}; stop/move "
                "that program or use a fresh server")
    if shutil.which("ufw"):
        _, out = run_cmd(["ufw", "status"])
        for port in ports:
            allowed = ufw_allows(out, port)
            if allowed is False:
                bad(f"ufw is active and port {port} is closed; "
                    f"open it with: ufw allow {port}/tcp")
            elif allowed:
                ok(f"ufw allows port {port}")
    if shutil.which("iptables"):
        _, out = run_cmd(["iptables", "-S", "INPUT"])
        for port in ports:
            allowed = iptables_allows(out, port)
            if allowed is False:
                bad(f"iptables blocks input and port {port} "
                    "is not allowed; open it")
    reachable, date_header, err = https_reachable(server + "/", pinned=True)
    if reachable:
        ok("current Moory server is reachable")
    else:
        bad(f"cannot reach current Moory server ({err}); fix internet/DNS")
    archive = ("https://deb.debian.org/" if osr.get("ID") == "debian"
               else "https://archive.ubuntu.com/")
    for label, url in (("GitHub", "https://github.com/"),
                       ("OS package archive", archive)):
        good, dh, err = https_reachable(url)
        date_header = date_header or dh
        if good:
            ok(f"{label} is reachable")
        else:
            bad(f"cannot reach {label} ({err}); fix internet on this server")
    if date_header:
        skew = clock_skew_seconds(date_header, time.time())
        if skew is not None and skew > 300:
            bad(f"server clock is off by about {int(skew)}s; "
                "fix NTP first, or certificates/login will fail")
        elif skew is not None:
            ok("server clock is OK")
    if reachable and token and not FAILURES:
        for port in ports:
            good, err = external_port_probe(server, token, port)
            if good:
                ok(f"port {port} is reachable from outside")
            else:
                bad(f"port {port} is not reachable from outside; open it "
                    "in the provider firewall/security group and on "
                    f"this server. Details: {err or 'no answer'}")
    elif reachable and token:
        note("external port test skipped: earlier checks failed")
    if FAILURES:
        print("\nTransfer did not start; nothing was installed. "
              "Fix the problems above and run the same command again; "
              "the link was not used (after 30 minutes, create "
              "a new link from the menu).", flush=True)
        return 1
    print("All checks passed; install and transfer will start.\n", flush=True)
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
'''

# Quiet bootstrap output: same Minimal Line bars and capped log as
# install/update (embedded because this runs before the checkout).
BOOTSTRAP_PROGRESS_SH = r'''
# --- Quiet progress output (same Minimal Line style as update) -------
# Full apt/git/pip output goes to a size-capped log file (1 MiB per
# file, newest 5 kept, 5 MiB total); the terminal shows only honest
# Download/Install step bars. Download is mint, Install is orange,
# and green means that stage is complete. Non-terminal output gets
# plain lines, no colour and no animation.
MQ_LOG=${MOORY_INSTALL_LOG:-}
MQ_TTY=0
[[ -t 1 && -z ${NO_COLOR:-} ]] && MQ_TTY=1
MQ_SPINNER='|/-\'
MQ_SPIN=0
mq_init_log() {
  if [[ -z $MQ_LOG ]]; then
    local dir=${MOORY_LOG_DIR:-/var/log/moory}
    install -d -o root -g root -m 700 "$dir" 2>/dev/null \
      || dir=$(mktemp -d)
    MQ_LOG="$dir/$1-$(date -u +%Y%m%dT%H%M%SZ)-$$.log"
    if ! { : >>"$MQ_LOG"; } 2>/dev/null; then
      # Log dir exists but is not writable by us (e.g. root-owned 700
      # while a test runs unprivileged): fall back instead of dying.
      dir=$(mktemp -d)
      MQ_LOG="$dir/$1-$(date -u +%Y%m%dT%H%M%SZ)-$$.log"
      : >>"$MQ_LOG"
    fi
    chmod 600 "$MQ_LOG"
    local n=0 total=0 f size
    while IFS= read -r f; do
      [[ -n $f ]] || continue
      n=$((n + 1)); size=$(stat -c %s "$f" 2>/dev/null || echo 0)
      total=$((total + size))
      if (( n > 5 || total > 5242880 )); then rm -f "$f"; fi
    done < <(ls -t "$dir"/install-*.log "$dir"/transfer-*.log 2>/dev/null)
  fi
  export MOORY_INSTALL_LOG="$MQ_LOG"
}
mq_trim_log() {
  [[ -n $MQ_LOG && -f $MQ_LOG ]] || return 0
  local size
  size=$(stat -c %s "$MQ_LOG" 2>/dev/null || echo 0)
  if (( size > 1048576 )); then
    tail -c 900000 "$MQ_LOG" >"$MQ_LOG.tmp" \
      && printf '\n[log truncated at size cap]\n' >>"$MQ_LOG.tmp" \
      && mv "$MQ_LOG.tmp" "$MQ_LOG" && chmod 600 "$MQ_LOG"
  fi
}
mq_term_width() {
  # Real terminal width: COLUMNS if exported, else ask the tty
  # itself (stty/tput). A phone terminal (Termius) is only about
  # 40-50 columns; the old fixed 28-char bar made the whole line
  # wrap, so every animation frame landed on a fresh line instead
  # of rewriting the same line.
  local width=${COLUMNS:-}
  if [[ ! $width =~ ^[0-9]+$ ]] || (( width < 10 )); then
    width=$(stty size </dev/tty 2>/dev/null | awk '{print $2}')
  fi
  if [[ ! $width =~ ^[0-9]+$ ]] || (( width < 10 )); then
    width=$(tput cols 2>/dev/null || true)
  fi
  if [[ ! $width =~ ^[0-9]+$ ]] || (( width < 10 )); then
    width=80
  fi
  printf '%s' "$width"
}
mq_bar() {
  local label=$1 done_steps=$2 total_steps=$3 current=$4
  local pct=$(( done_steps * 100 / total_steps ))
  local bar_width=28
  if (( MQ_TTY )); then
    # Fit label + bar + percent + counts + spinner + status into
    # width-1 columns so the line can never wrap. On a narrow
    # terminal the bar shrinks and the status is shortened; the
    # stage label, percentage and step count always stay.
    local counts="($done_steps/$total_steps)"
    local budget=$(( $(mq_term_width) - 1 ))
    # +2 for the left indent so the whole line still fits.
    local avail=$(( budget - 20 - ${#counts} ))
    if (( avail < 28 + ${#current} )); then
      bar_width=$(( avail * 2 / 5 ))
      if (( bar_width < 4 )); then bar_width=4; fi
      if (( bar_width > 28 )); then bar_width=28; fi
      if (( bar_width > avail )); then bar_width=$avail; fi
      if (( bar_width < 0 )); then bar_width=0; fi
      local room=$(( avail - bar_width ))
      if (( ${#current} > room )); then
        if (( room >= 2 )); then
          current="${current:0:$((room - 1))}…"
        elif (( room == 1 )); then
          current='…'
        else
          current=''
        fi
      fi
    fi
  fi
  local filled=$(( done_steps * bar_width / total_steps )) bar="" i
  local filled_bar="" empty_bar=""
  for ((i = 0; i < bar_width; i++)); do
    if (( i < filled )); then bar+='━'; filled_bar+='━';
    else bar+='─'; empty_bar+='─'; fi
  done
  if (( MQ_TTY )); then
    local colour='251;146;60' frame=${MQ_SPINNER:MQ_SPIN%4:1}
    local status_colour='170;175;185'
    if [[ $label == Download ]]; then colour='52;211;153'; fi
    if (( done_steps >= total_steps )); then
      frame='✔'; status_colour='74;222;128'
    fi
    # Blank line before the bar block, two-space left indent:
    # the bar must not stick to the window edges.
    if [[ ${MQ_BAR_ACTIVE:-0} != 1 ]]; then printf '\n'; MQ_BAR_ACTIVE=1; fi
    printf '\r\033[K  \033[38;2;%sm%-8s\033[0m \033[38;2;%sm%s\033[38;2;55;60;72m%s\033[0m %3d%% (%d/%d) \033[38;2;%sm%s %s\033[0m' \
      "$colour" "$label" "$colour" "$filled_bar" "$empty_bar" \
      "$pct" "$done_steps" "$total_steps" "$status_colour" \
      "$frame" "$current"
  else
    printf '%s %s %d%% (%d/%d) %s\n' \
      "$label" "$bar" "$pct" "$done_steps" "$total_steps" "$current"
  fi
}
mq_next_line() {
  # Move to the next bar (Download -> Install) inside the same
  # block: end this line only, no blank line between the bars.
  # The block keeps its blank line above and below.
  if (( MQ_TTY )) && [[ ${MQ_BAR_ACTIVE:-0} == 1 ]]; then
    printf '\n'
  fi
  return 0
}
mq_finish_line() {
  # End the bar line plus one blank line after the block.
  if (( MQ_TTY )) && [[ ${MQ_BAR_ACTIVE:-0} == 1 ]]; then
    printf '\n\n'; MQ_BAR_ACTIVE=0
  fi
  return 0
}
mq_fail() {
  mq_finish_line
  printf '✘ %s failed.\n' "$1" >&2
  if [[ -n $MQ_LOG && -r $MQ_LOG ]]; then
    local detail
    detail=$(grep -Ei 'fatal|error|failed|traceback|exception|denied|not found' \
      "$MQ_LOG" | tail -n 1 || true)
    # Show the END of a long error line: the cause sits at the tail,
    # cutting from the start hid it.
    if (( ${#detail} > 300 )); then detail="...${detail: -297}"; fi
    [[ -z $detail ]] || printf '%s\n' "$detail" >&2
    printf 'Full log: %s\n' "$MQ_LOG" >&2
  fi
}
# Run one named step quietly: output lands in the capped log, the
# terminal bar animates gently while it runs (terminal only).
mq_run() {
  local label=$1 done_steps=$2 total_steps=$3 current=$4
  shift 4
  mq_bar "$label" "$done_steps" "$total_steps" "$current"
  printf '== %s: %s ==\n' "$label" "$current" >>"$MQ_LOG"
  local status=0
  if (( ! MQ_TTY )); then
    "$@" >>"$MQ_LOG" 2>&1 || status=$?
  else
    "$@" >>"$MQ_LOG" 2>&1 &
    local pid=$!
    while kill -0 "$pid" 2>/dev/null; do
      MQ_SPIN=$((MQ_SPIN + 1))
      mq_bar "$label" "$done_steps" "$total_steps" "$current"
      sleep 0.2
    done
    wait "$pid" || status=$?
  fi
  mq_trim_log
  if (( status != 0 )); then mq_fail "$current"; fi
  return "$status"
}
# --- end quiet progress output ---------------------------------------
'''


def bootstrap_script(session: dict, token: str) -> str:
    commit = session["source_commit"]
    authority = session["domain"]
    if session["https_port"] != 443:
        authority += f":{session['https_port']}"
    source_ip = session.get("source_ip", "")
    cert_pin = session.get("cert_pin", "")
    receive_extra = ""
    if source_ip:
        receive_extra = f" --source-ip {source_ip}"
        if cert_pin:
            receive_extra += f" --cert-pin {cert_pin}"
    script = f"""#!/usr/bin/env bash
# Moory transfer bootstrap (one-time link). First runs the automatic
# destination preflight (ports free + reachable from outside, OS, disk,
# RAM, firewall, internet, clock) and stops before installing or
# transferring anything if a check fails; the link is not consumed.
# Then installs the pinned version and hands over to the receiver.
set -Eeuo pipefail
[[ ${{EUID}} -eq 0 ]] || {{ echo "Run with sudo." >&2; exit 1; }}
export DEBIAN_FRONTEND=noninteractive
{BOOTSTRAP_PROGRESS_SH}mq_init_log transfer
if ! command -v python3 >/dev/null 2>&1; then
  install_python() {{ apt-get update && apt-get install -y python3; }}
  mq_run Download 0 4 "preparing checks" install_python
fi
MOORY_TRANSFER_TOKEN={token} python3 - https://{authority} {session["https_port"]} <<'MOORY_PREFLIGHT_EOF'
{DEST_PREFLIGHT_PY}MOORY_PREFLIGHT_EOF
download_packages() {{
  apt-get update && apt-get install -y git curl ca-certificates age python3 iproute2
  command -v age >/dev/null 2>&1 && command -v age-keygen >/dev/null 2>&1
}}
mq_run Download 1 4 "installing system packages" download_packages
fetch_source() {{
REPO_URL=https://github.com/dalmaktube-creator/DV-Moory.git
if [[ -d /opt/moory/.git ]]; then
  git -C /opt/moory fetch --tags origin
  git -C /opt/moory fetch origin {commit} || true
  git -C /opt/moory checkout --detach {commit}
else
  rm -rf /opt/moory
  git clone --depth 1 --branch main "$REPO_URL" /opt/moory
  git -C /opt/moory fetch --depth 1 origin {commit} || true
  git -C /opt/moory checkout --detach {commit}
fi
}}
mq_run Download 2 4 "downloading Moory source" fetch_source
# No completion bar here: the receiver continues this
# same Download bar (3/4 bundle, 4/4 complete), so the terminal
# shows one Download bar for the whole transfer, not two.
[[ $(git -C /opt/moory rev-parse HEAD) == {commit} ]] || {{ echo "Pinned commit checkout failed" >&2; exit 1; }}
exec python3 /opt/moory/scripts/transfer.py receive \\
  --server https://{authority} --token {token}{receive_extra}
"""
    if source_ip:
        # Hand the pinned endpoint to the embedded preflight too, so
        # its reachability + port-check calls also bypass DNS and
        # verify this server's certificate before sending the token.
        script = script.replace(
            "MOORY_TRANSFER_TOKEN=",
            f"MOORY_SOURCE_IP={source_ip} MOORY_CERT_PIN={cert_pin} "
            "MOORY_TRANSFER_TOKEN=", 1)
    return script


# configure-caddy.sh runs `caddy fmt --overwrite` on the managed site,
# which rewrites indentation to tabs; older/hand-written sites may use
# spaces. Accept either known shape, anchored to the loopback proxy
# line, and insert the route in the file's own indentation style.
_CADDY_PROXY_RE = re.compile(
    r"^([ \t]*)reverse_proxy[ \t]+127\.0\.0\.1:\d+\b", re.M)
_CADDY_ROUTE_RE = re.compile(
    r"^[ \t]*handle_path (?:/t|/moory-transfer)/\* \{[ \t]*\n"
    r"[ \t]*reverse_proxy[ \t]+127\.0\.0\.1:\d+[ \t]*\n"
    r"[ \t]*\}[ \t]*\n", re.M)


def _caddy_route_text(indent: str) -> str:
    inner = indent + ("\t" if "\t" in indent else "    ")
    return (f"{indent}handle_path {TRANSFER_ROUTE}/* {{\n"
            f"{inner}reverse_proxy 127.0.0.1:{TRANSFER_PORT}\n"
            f"{indent}}}\n")


def _daemon_path(path: str) -> str:
    """Map the short public route (and the legacy long one) to daemon paths."""
    if path.startswith("/moory-transfer/bootstrap/"):
        return "/" + path[len("/moory-transfer/bootstrap/"):]
    if path.startswith("/moory-transfer/"):
        return path[len("/moory-transfer"):]
    if path.startswith(TRANSFER_ROUTE + "/"):
        return path[len(TRANSFER_ROUTE):]
    return path


def _daemon_code_sha() -> str:
    """Hash of the transfer code THIS process is running.

    A stale daemon left by an earlier session answers /status from the
    new session file, so state/epoch alone cannot tell it apart from a
    fresh daemon; its code hash can.  create-link refuses to hand out
    a command served by code other than its own."""
    try:
        return _hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    except OSError:
        return ""


def _daemon_status_ok(payload: dict, *, expected_epoch=None,
                      expected_sha: str = "") -> tuple[bool, str]:
    if expected_epoch is not None and payload.get("epoch") != expected_epoch:
        return False, (f"daemon serves epoch {payload.get('epoch')}, "
                       f"expected {expected_epoch} (stale daemon?)")
    if expected_sha and payload.get("daemon_sha") != expected_sha:
        return False, ("stale transfer daemon from an earlier version "
                       "is still running")
    return True, ""


def _caddy_validate_reload(layout: Layout, site: Path, original: str,
                           runner=None) -> None:
    """Validate + reload, restoring the previous site on any failure.

    Writing the route and then failing validate/reload used to leave
    the broken/unloaded config on disk: the running Caddy answered
    /t/* with 404 and the next Caddy restart could fail outright."""
    if str(layout.prefix) != "/" and runner is None:
        return  # test prefix: never touch the host Caddy
    runner = runner or run
    try:
        runner(["caddy", "validate", "--config", "/etc/caddy/Caddyfile"])
        runner(["systemctl", "reload", "caddy"])
    except Exception as exc:
        site.write_text(original)
        try:
            runner(["caddy", "validate", "--config",
                    "/etc/caddy/Caddyfile"], check=False)
            runner(["systemctl", "reload", "caddy"], check=False)
        except Exception:
            pass
        raise TransferError(
            f"Caddy validate/reload failed ({exc}); the previous "
            "Caddy site was restored and no transfer command was "
            "created. Fix Caddy (systemctl status caddy), then create "
            "the link again") from exc


def caddy_route(layout: Layout, *, add: bool, runner=None) -> None:
    """Add/remove the temporary transfer route in the managed Caddy site."""
    site = layout.p("etc/caddy/conf.d/moory.caddy")
    if not site.is_file():
        if add:
            raise TransferError("Caddy site /etc/caddy/conf.d/moory.caddy not found")
        return
    text = site.read_text()
    original = text
    has_route = ("handle_path /t/*" in text
                 or "handle_path /moory-transfer/*" in text)
    if add and "handle_path /t/*" not in text:
        # Replace any legacy long route with the short one.
        text, _ = _CADDY_ROUTE_RE.subn("", text)
        match = _CADDY_PROXY_RE.search(text)
        if match is None:
            raise TransferError("managed Caddy site has an unexpected shape; "
                                "refusing to edit it")
        route = _caddy_route_text(match.group(1))
        text = text[:match.start()] + route + text[match.start():]
        site.write_text(text)
    elif not add and has_route:
        cleaned, removed = _CADDY_ROUTE_RE.subn("", text)
        if not removed:
            raise TransferError("managed Caddy site has an unexpected shape; "
                                "refusing to edit it")
        site.write_text(cleaned)
    # Never swallow a failed reload: the file would contain the
    # route while the running Caddy still answers /t/* with the
    # MCP app's 404, and the owner would get a broken command.
    # Reload even when the route was already in the file, for
    # the same reason (file state is not running state).  On failure
    # the previous site file is restored (see helper).
    _caddy_validate_reload(layout, site, original, runner=runner)


def verify_transfer_route(layout: Layout, domain: str,
                          https_port: int, timeout: float = 15.0,
                          expected_epoch=None,
                          expected_sha: str = "") -> None:
    """Prove the printed command can work before printing it.

    Polls the daemon directly and then the public route through
    Caddy on loopback (SNI/Host for the domain, certificate
    verified). Raises instead of handing out a command that would
    404/502 on the new server. Skipped under a test prefix.
    """
    if str(layout.prefix) != "/" or not domain:
        return
    import socket
    import ssl
    deadline = time.time() + timeout
    last = "daemon did not answer"
    while time.time() < deadline:
        try:
            with _urlreq.urlopen(
                    f"http://127.0.0.1:{TRANSFER_PORT}/status",
                    timeout=2) as resp:
                if resp.status != 200:
                    last = f"daemon status {resp.status}"
                    time.sleep(0.5)
                    continue
                payload = json.loads(resp.read().decode() or "{}")
            ok, reason = _daemon_status_ok(
                payload, expected_epoch=expected_epoch,
                expected_sha=expected_sha)
            if not ok:
                last = reason
                time.sleep(0.5)
                continue
        except Exception as exc:
            last = f"daemon: {type(exc).__name__}"
            time.sleep(0.5)
            continue
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection(("127.0.0.1", https_port),
                                          timeout=3) as raw:
                with ctx.wrap_socket(raw, server_hostname=domain) as tls:
                    tls.sendall(
                        f"GET {TRANSFER_ROUTE}/status HTTP/1.1\r\n"
                        f"Host: {domain}\r\nConnection: close\r\n\r\n"
                        .encode())
                    head = tls.recv(256).decode(errors="replace")
            if " 200 " in head.split("\r\n", 1)[0]:
                return
            last = f"Caddy route answered: {head.splitlines()[0] if head else 'empty'}"
        except Exception as exc:
            last = f"Caddy route: {type(exc).__name__}: {exc}"
        # Route present in the file but not live: reload once more.
        run(["systemctl", "reload", "caddy"], check=False)
        time.sleep(0.5)
    raise TransferError(
        f"transfer route is not answering ({last}); link not shown, "
        "check Caddy (systemctl status caddy) and create the link again")



def _client_ip(headers, peer: str) -> str:
    """Real destination IP: last X-Forwarded-For entry (appended by our
    Caddy; earlier entries are client-spoofable and ignored), else peer.
    Only global or loopback addresses are ever probed, so the endpoint
    cannot be used to reach the source server's LAN."""
    import ipaddress
    forwarded = headers.get("X-Forwarded-For", "") if headers else ""
    candidate = forwarded.rsplit(",", 1)[-1].strip() if forwarded else peer
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        raise TransferError("could not determine the new server's IP")
    if getattr(ip, "scope_id", None) or ip.is_multicast or not (
            _is_global_unicast(ip) or ip.is_loopback):
        raise TransferError("new server IP is not a public address; "
                            "external port check is not possible")
    return str(ip)


def probe_destination_port(ip: str, port: int, nonce: str,
                           timeout: float = 6.0) -> bool:
    """Connect back to the destination and verify its one-time nonce."""
    import socket
    if not re.fullmatch(r"[0-9a-f]{32}", nonce or ""):
        return False
    try:
        with socket.create_connection((ip, port), timeout=timeout) as conn:
            conn.settimeout(timeout)
            data = conn.recv(256)
    except OSError:
        return False
    return nonce.encode() in data


def _bootstrap_error_script(message: str) -> str:
    """Clear owner-facing failure for an expired/used/invalid link.

    The bootstrap command is `curl -fsSL ... | sudo bash`: an HTTP
    error status makes curl hide the JSON body, so the owner only saw
    "curl: (22) ... 403".  Returning a tiny shell script that prints
    the real reason (and exits 1) is the only way the message reaches
    the terminal through that pipe.  The message is static text from
    check_session, never request input."""
    clean = " ".join(str(message).replace("'", "").split())
    return ("#!/usr/bin/env bash\n"
            f"echo 'Moory transfer: {clean}' >&2\n"
            "echo 'Create a new transfer link from the menu on the old "
            "server, then run the new command on this server.' >&2\n"
            "exit 1\n")


def _cleanup_failed_link(layout: Layout) -> None:
    """Best-effort undo when link creation fails after the session or
    route was written, so no half-live link/route/daemon is left for
    the owner to guess about.  The next create-link starts clean."""
    layout.session_file.unlink(missing_ok=True)
    try:
        caddy_route(layout, add=False)
    except Exception:
        pass
    if str(layout.prefix) == "/" and shutil.which("systemctl"):
        run(["systemctl", "stop", "moory-transfer"], check=False)


class TransferDaemon:
    """Loopback-only session server; Caddy terminates TLS in front."""

    def __init__(self, layout: Layout, port: int = TRANSFER_PORT):
        self.layout = layout
        self.port = port
        self.httpd: ThreadingHTTPServer | None = None

    def handler_class(self):
        daemon = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # never log tokens/URLs
                pass

            def _send(self, code, body: bytes, ctype="application/json"):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _json(self, code, obj):
                self._send(code, (json.dumps(obj) + "\n").encode())

            def _body(self) -> dict:
                length = int(self.headers.get("Content-Length") or 0)
                if length > 65536:
                    raise TransferError("request too large")
                return json.loads(self.rfile.read(length) or b"{}")

            def do_GET(self):
                self.path = _daemon_path(self.path)
                try:
                    if self.path.startswith("/") and self.path != "/status":
                        token = self.path[1:]
                        session = check_session(daemon.layout, token)
                        self._send(200, bootstrap_script(session, token).encode(),
                                   "text/x-shellscript")
                    elif self.path == "/status":
                        session = load_session(daemon.layout)
                        payload = {k: session.get(k) for k in
                                   ("state", "epoch", "expires_at")}
                        payload["daemon_sha"] = _daemon_code_sha()
                        self._json(200, payload)
                    else:
                        self._json(404, {"error": "not found"})
                except TransferError as exc:
                    if self.path == "/status":
                        self._json(403, {"error": str(exc)})
                    else:
                        # Bootstrap fetch: explain in shell, see
                        # _bootstrap_error_script (curl -f hides JSON).
                        self._send(200,
                                   _bootstrap_error_script(str(exc)).encode(),
                                   "text/x-shellscript")

            def do_POST(self):
                self.path = _daemon_path(self.path)
                try:
                    body = self._body()
                    token = body.get("token", "")
                    if self.path == "/port-check":
                        session = check_session(daemon.layout,
                                                body.get("token", ""))
                        port = int(body.get("port") or 0)
                        allowed = {80, 443, int(session["https_port"])}
                        if port not in allowed:
                            raise TransferError("port check not allowed")
                        ip = _client_ip(self.headers,
                                        self.client_address[0])
                        ok = probe_destination_port(
                            ip, port, str(body.get("nonce", "")))
                        self._json(200, {"ok": ok, "port": port})
                    elif self.path == "/hello":
                        session = check_session(daemon.layout, token,
                                                body.get("recipient", ""))
                        plaintext = build_bundle(
                            daemon.layout, epoch=session["epoch"],
                            allow_dirty=session["allow_dirty"],
                            include_lab=session["include_lab"], kind="full")
                        if session.get("new_domain"):
                            plaintext = _with_new_domain(plaintext,
                                                         session["new_domain"])
                        ciphertext = age_encrypt(session["bound_recipient"], plaintext)
                        session["state"] = "staged-sent"
                        save_session(daemon.layout, session)
                        self._send(200, ciphertext, "application/octet-stream")
                    elif self.path == "/ready":
                        session = check_session(daemon.layout, token,
                                                body.get("recipient", ""))
                        ciphertext = daemon.on_ready(session)
                        self._send(200, ciphertext, "application/octet-stream")
                        _threading.Thread(target=daemon.shutdown_soon,
                                          daemon=True).start()
                    elif self.path == "/abort":
                        check_session(daemon.layout, token)
                        daemon.abort()
                        self._json(200, {"ok": True})
                    else:
                        self._json(404, {"error": "not found"})
                except TransferError as exc:
                    self._json(403, {"error": str(exc)})
                except Exception as exc:  # fail loudly, keep daemon alive
                    self._json(500, {"error": f"{type(exc).__name__}: {exc}"})

        return Handler

    def on_ready(self, session: dict) -> bytes:
        # New server is staged+verified: freeze/fence here, final delta.
        return freeze_old(self.layout, session)

    def abort(self) -> None:
        self.layout.session_file.unlink(missing_ok=True)
        caddy_route(self.layout, add=False)
        _threading.Thread(target=self.shutdown_soon, daemon=True).start()

    def shutdown_soon(self) -> None:
        time.sleep(0.5)
        if self.httpd:
            self.httpd.shutdown()

    def serve(self) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port),
                                         self.handler_class())
        try:
            self.httpd.serve_forever()
        finally:
            self.httpd.server_close()


def _with_new_domain(plaintext: bytes, new_domain: str) -> bytes:
    manifest, payload = parse_bundle(plaintext)
    manifest["new_domain"] = new_domain
    # Rebuild tar with the amended manifest (checksums unchanged).
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
        info = tarfile.TarInfo("manifest.json"); info.size = len(raw); info.mode = 0o600
        tar.addfile(info, io.BytesIO(raw))
        modes = {f["dest"]: f["mode"] for f in manifest["files"]}
        for dest, data in sorted(payload.items()):
            info = tarfile.TarInfo(f"payload/{dest}")
            info.size = len(data); info.mode = modes[dest]
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _post(server: str, path: str, obj: dict, timeout: int = 900,
          source_ip: str = "", cert_pin: str = "") -> bytes:
    if source_ip:
        # Pinned-IP transport: connect to the source IP, verify TLS
        # for the domain (SNI + hostname) and the certificate
        # fingerprint from the bootstrap command before sending the
        # token.  DNS is never consulted, so an early DNS move only
        # drops MCP/AI access, never the transfer itself.
        import http.client
        import socket
        import ssl
        import urllib.parse
        parsed = urllib.parse.urlsplit(server)
        host = parsed.hostname or ""
        port = parsed.port or 443
        ctx = ssl.create_default_context()
        try:
            raw = socket.create_connection((source_ip, port),
                                           timeout=timeout)
            try:
                tls = ctx.wrap_socket(raw, server_hostname=host)
            except Exception:
                raw.close(); raise
            der = tls.getpeercert(binary_form=True) or b""
            if cert_pin and _hashlib.sha256(der).hexdigest() != cert_pin:
                tls.close()
                raise TransferError(
                    "source certificate pin mismatch; the server at "
                    f"{source_ip} is not the one that created the link. "
                    "Create a fresh transfer link from the menu.")
            conn = http.client.HTTPSConnection(host, port, timeout=timeout,
                                               context=ctx)
            conn.sock = tls
            try:
                conn.request(
                    "POST", TRANSFER_ROUTE + path,
                    body=json.dumps(obj).encode(),
                    headers={"Content-Type": "application/json",
                             "Host": host if port == 443
                             else f"{host}:{port}"})
                resp = conn.getresponse()
                data = resp.read()
            finally:
                conn.close()
        except TransferError:
            raise
        except Exception as exc:
            raise TransferError(
                f"could not reach the old server at its IP {source_ip}: "
                f"{type(exc).__name__}: {exc}") from exc
        if resp.status != 200:
            raise TransferError(
                f"old server refused {path}: "
                f"{_error_tail(data)}")
        return data
    req = _urlreq.Request(server.rstrip("/") + TRANSFER_ROUTE + path,
                          data=json.dumps(obj).encode(),
                          headers={"Content-Type": "application/json"},
                          method="POST")
    try:
        with _urlreq.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except _urlreq.HTTPError as exc:
        detail = _error_tail(exc.read())
        raise TransferError(f"old server refused {path}: {detail}") from exc


def clone_projects(layout: Layout, manifest: dict) -> list[str]:
    """Reclone clean projects; transferred dirty clones are already here."""
    done = []
    transferred = {r["name"] for r in manifest.get("transferred_repos", [])}
    ssh_config = layout.p("srv/moory/.ssh/config")
    ssh_text = ssh_config.read_text(errors="replace") if ssh_config.is_file() else ""
    token_file = layout.p("srv/moory/config/github-token")
    for proj in manifest.get("projects", []):
        name, repo, branch = proj["name"], proj["repo"], proj["branch"] or "main"
        path = layout.p(proj["path"] or f"/srv/moory/repos/{name}")
        if name in transferred or (path / ".git").exists():
            done.append(name)
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        alias = f"github-moory-{name.replace('_', '-')}"
        env = dict(os.environ, HOME=str(layout.p("srv/moory")),
                   GIT_TERMINAL_PROMPT="0")
        askpass = None
        if f"Host {alias}" in ssh_text:
            url = f"git@{alias}:{repo}.git"
        else:
            url = f"https://github.com/{repo}.git"
            if token_file.is_file():
                fd, askpass = tempfile.mkstemp(prefix="moory-askpass-")
                with os.fdopen(fd, "w") as fh:
                    fh.write(f"#!/bin/sh\ncat {token_file}\n")
                os.chmod(askpass, 0o700)
                env["GIT_ASKPASS"] = askpass
                env["GIT_USERNAME"] = "x-access-token"
        try:
            proc = subprocess.run(
                ["git", "clone", "--branch", branch, url, str(path)],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=1800)
            if proc.returncode != 0:
                raise TransferError(
                    f"clone of {name} failed: "
                    f"{_error_tail(proc.stderr, 300)}")
        finally:
            if askpass:
                os.unlink(askpass)
        head = git(path, "rev-parse", "HEAD")
        if proj.get("head") and head != proj["head"]:
            print(f"note: {name} HEAD moved since export "
                  f"({proj['head'][:8]} -> {head[:8]}); using current {branch}")
        done.append(name)
    return done


def staged_install(layout: Layout, manifest: dict) -> None:
    """Install the pinned version unattended, Caddy deferred to cutover."""
    env = layout.install_env()
    answer = layout.p("etc/moory/transfer-answer.env")
    domain = manifest.get("new_domain") or manifest.get("domain", "")
    lines = {
        "MOORY_ROOT": manifest.get("root", "/srv/moory"),
        "MOORY_PORT": str(manifest.get("port", 8787)),
        "MOORY_DOMAIN": domain,
        "MOORY_HTTPS_PORT": str(manifest.get("https_port", 443)),
        "MOORY_CONFIGURE_CADDY": "0",
        "MOORY_GITHUB_AUTH_MODE": "existing",
        "MOORY_SOURCE_REF": manifest["source_commit"],
    }
    for key in ("MOORY_TOOL_PROFILE", "MOORY_READ_ONLY", "MOORY_LEGACY_TOKEN_DISABLED"):
        if env.get(key):
            lines[key] = env[key]
    answer.parent.mkdir(parents=True, exist_ok=True)
    answer.write_text("".join(f"{k}={v}\n" for k, v in lines.items()))
    os.chmod(answer, 0o600)
    installer = layout.p("opt/moory/scripts/install.sh")
    if not installer.is_file():
        raise TransferError(f"pinned installer not found: {installer}")
    proc = subprocess.run(
        [str(installer), "--unattended", "--config", str(answer)],
        timeout=1800)
    if proc.returncode != 0:
        log = os.environ.get("MOORY_INSTALL_LOG", "")
        raise TransferError(
            "pinned install failed"
            + (f"; full log: {log}" if log else ""))
    answer.unlink(missing_ok=True)



def _bar(label: str, done: int, total: int, current: str) -> None:
    """Minimal Line step bar, same style as install/update.

    Download is mint, Install is orange, green only on completion;
    plain lines (no colour/animation) when output is not a terminal.
    """
    pct = done * 100 // total
    filled = done * 28 // total
    filled_bar, empty_bar = "━" * filled, "─" * (28 - filled)
    if sys.stdout.isatty() and not os.environ.get("NO_COLOR"):
        colour = "52;211;153" if label == "Download" else "251;146;60"
        frame, status = "|", "170;175;185"
        if done >= total:
            frame, status = "✔", "74;222;128"
        print(f"\r\033[K\033[38;2;{colour}m{label:<8}\033[0m "
              f"\033[38;2;{colour}m{filled_bar}\033[38;2;55;60;72m"
              f"{empty_bar}\033[0m {pct:3d}% ({done}/{total}) "
              f"\033[38;2;{status}m{frame} {current}\033[0m",
              end="\n" if done >= total else "", flush=True)
    else:
        print(f"{label} {filled_bar}{empty_bar} {pct}% "
              f"({done}/{total}) {current}", flush=True)


def port_listeners(port: int, protocol: str = "tcp", *,
                   runner=None) -> list[str] | None:
    """Program names listening on a port (via ss), [] when free.

    None means "could not verify" (ss missing/failed): callers must
    fail closed, never treat an unverifiable port as free.  A listener
    whose program ss cannot name is reported as "<unknown program>"
    instead of being silently ignored."""
    flags = "-lntp" if protocol == "tcp" else "-lnup"
    runner = runner or (lambda cmd: subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15))
    try:
        proc = runner(["ss", "-H", flags, f"sport = :{port}"])
    except (OSError, subprocess.TimeoutExpired):
        return None
    if getattr(proc, "returncode", 0):
        return None
    out = proc.stdout.decode(errors="replace") \
        if isinstance(proc.stdout, bytes) else (proc.stdout or "")
    names = sorted(set(re.findall(r'users:\(\("([^"]+)"', out)))
    lines = [line for line in out.splitlines() if line.strip()]
    if lines and not names:
        return ["<unknown program>"]
    if any("users:((" not in line for line in lines):
        names.append("<unknown program>")
    return sorted(set(names))


def check_activation_ready(layout: Layout, manifest: dict, *,
                           listeners=None, validator=None) -> None:
    """Re-check destination ports + Caddy config BEFORE the old server
    freezes.  Regression: preflight saw 80/443 free, but by activation
    time another program on the destination (Xray/psiphon host) had
    taken port 80, so Caddy failed to bind AFTER the old server was
    already frozen and activation needed a manual resume.  Nothing in
    our own flow holds 80 at that point (the external probe listener
    closes, `caddy validate` does not bind, and the staged install's
    package Caddy is whitelisted by name).  Failing here keeps the old
    server live; fix and rerun the same command (identity/recipient
    are reused)."""
    real = str(layout.prefix) == "/"
    if not real and listeners is None and validator is None:
        return  # prefixed test layout: no host ports to check
    https_port = int(manifest.get("https_port", 443))
    lab = manifest.get("lab") or {}
    # Caddy needs TCP 80 (HTTP-01 + redirect) and TCP+UDP on the HTTPS
    # port (HTTP/3); an enabled lab site additionally needs 443.
    checks = [(80, "tcp"), (https_port, "tcp"), (https_port, "udp")]
    if lab.get("enabled") and lab.get("domain"):
        checks += [(443, "tcp"), (443, "udp")]
    for port, protocol in sorted(set(checks)):
        if listeners is not None:
            try:
                names = listeners(port, protocol)
            except TypeError:  # older one-argument test doubles
                names = listeners(port) if protocol == "tcp" else []
        else:
            names = port_listeners(port, protocol)
        if names is None:
            raise TransferError(
                f"could not verify whether {protocol.upper()} port "
                f"{port} on this server is free (ss failed). The old "
                "server was NOT frozen and is still live. Fix ss / "
                "iproute2 on this server, then run the same transfer "
                "command again.")
        blockers = [n for n in names if n != "caddy"]
        if blockers:
            raise TransferError(
                f"{protocol.upper()} port {port} on this server is "
                f"now used by {', '.join(blockers)}; Caddy needs it "
                "for Moory. The old server was NOT frozen and is "
                f"still live. Free port {port} (stop/move that "
                "program), then run the same transfer command again.")
    if validator is not None:
        ok, detail = validator()
    elif real and shutil.which("caddy") and \
            layout.p("etc/caddy/Caddyfile").is_file():
        proc = run(["caddy", "validate", "--config",
                    "/etc/caddy/Caddyfile"], check=False, timeout=60)
        ok = proc.returncode == 0
        detail = _error_tail(proc.stderr or proc.stdout)
    else:
        ok, detail = True, ""
    if not ok:
        raise TransferError(
            "existing Caddy config on this server does not validate: "
            f"{detail}. The old server was NOT frozen and is still "
            "live. Fix the Caddy config, then run the same transfer "
            "command again.")


ACTIVATION_RETRY_DELAYS = (5, 10, 20, 40, 60)


def activate_with_retry(layout: Layout, manifest: dict, *,
                        activator=None, checker=None,
                        delays=ACTIVATION_RETRY_DELAYS,
                        sleep=time.sleep, print_fn=print) -> None:
    """Activate, retrying automatically instead of demanding a manual
    resume.  A port grabbed between the pre-freeze check and cutover
    (or a transient bind/restart race) gets a bounded window -- about
    two minutes -- during which the holder is named on every attempt
    so the owner can free it live; activation then completes by
    itself.  Only after the window is the error raised, with the
    resume instructions.  Retrying is safe: activation is idempotent
    (service enable + Caddy site rewrite/restart) and the transfer
    state is written only on success."""
    activator = activator or activate_new
    checker = checker or check_activation_ready
    last: TransferError | None = None
    for attempt in range(len(delays) + 1):
        try:
            checker(layout, manifest)
            activator(layout, manifest)
            return
        except TransferError as exc:
            last = exc
            if attempt >= len(delays):
                break
            delay = delays[attempt]
            print_fn(f"Activation attempt {attempt + 1} did not "
                     f"finish: {exc}")
            print_fn(f"Retrying automatically in {delay}s "
                     f"(attempt {attempt + 2}/{len(delays) + 1}); "
                     "free the named port now if one is listed. "
                     "Do not change DNS yet.")
            sleep(delay)
    raise last  # type: ignore[misc]


def _manifest_file(layout: Layout) -> Path:
    return layout.p("etc/moory/transfer-manifest.json")


def resume_activation(layout: Layout) -> dict:
    """Finish a cutover whose activation failed after the final delta
    was applied (old server already frozen).  Idempotent: safe to run
    again after fixing the cause (e.g. freeing port 80)."""
    path = _manifest_file(layout)
    if not path.is_file():
        raise TransferError(
            "no interrupted activation found on this server "
            f"({path} missing); nothing to resume")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise TransferError(f"saved transfer manifest is unreadable: {exc}")
    repair_and_verify_repos(layout)
    activate_with_retry(layout, manifest)
    maybe_complete_certificate(layout)
    return {"state": "active", "epoch": manifest.get("epoch"),
            "manifest": manifest}


def receive(layout: Layout, server: str, token: str, *,
            skip_install: bool = False, skip_clone: bool = False,
            staged_only: bool = False, wait_dns: bool = True,
            source_ip: str = "", cert_pin: str = "") -> dict:
    """New-server side, staged phase: bundle -> trial decrypt -> install
    pinned -> clones -> loopback health.  The old server is still the
    live primary throughout; nothing here is reachable from outside."""
    # Both binaries, before /hello consumes/binds the link: age alone
    # missing used to surface only at trial decryption.
    for binary in ("age", "age-keygen"):
        if not shutil.which(binary):
            raise TransferError(
                f"{binary} is not installed on this server "
                "(apt-get install -y age); the transfer link was "
                "not used, fix it and run the same command again")
    identity = layout.p("etc/moory/transfer-age.key")
    recipient = age_keygen(identity)
    # Continue the bootstrap's single Download bar when it handed
    # over to us (it exports the log path); a standalone receive
    # starts its own 0/2 bar.
    continued = bool(os.environ.get("MOORY_INSTALL_LOG"))
    _bar("Download", 3 if continued else 0, 4 if continued else 2,
         "downloading encrypted bundle")
    ciphertext = _post(server, "/hello",
                       {"token": token, "recipient": recipient},
                       source_ip=source_ip, cert_pin=cert_pin)
    bundle_path = layout.p("run/moory-transfer/bundle.age")
    bundle_path.parent.mkdir(parents=True, exist_ok=True)
    bundle_path.write_bytes(ciphertext)
    os.chmod(bundle_path, 0o600)
    # Trial decryption + checksum verification BEFORE anything is applied
    # and long before the old server freezes.
    manifest, payload = verify_bundle(identity, bundle_path)
    _bar("Download", 4 if continued else 2, 4 if continued else 2,
         "download complete")
    print(f"✓ Bundle verified: epoch {manifest['epoch']}, "
          f"{len(payload)} files, pinned commit {manifest['source_commit'][:8]}")
    # Fail fast, before the long staged install/clones: if another
    # program already holds 80/443 here, say so (by name) while the
    # old server is still live instead of after staging.
    check_activation_ready(layout, manifest)
    apply_bundle(layout, manifest, payload, state="staging")
    if not skip_install:
        staged_install(layout, manifest)
        # Installer rewrites install.env; re-apply state/registry exactly.
        apply_bundle(layout, manifest, payload, state="staging")
    if not skip_clone:
        print("Cloning clean projects...")
        clone_projects(layout, manifest)
    # Clones/restores run as root; repair ownership and prove Git
    # works as moory for every registered project BEFORE the old
    # server is asked to freeze, so a broken repo stops the transfer
    # while the old server is still the live primary.
    verified = repair_and_verify_repos(layout)
    print(f"✓ Repository ownership repaired; Git verified for "
          f"{len(verified)} project(s).")
    result = {"manifest": manifest, "recipient": recipient,
              "identity": str(identity), "bundle": str(bundle_path)}
    if staged_only:
        return result
    # Cutover: old server freezes/fences itself and returns the final
    # delta; only then does this server become active.  Never two live
    # primaries: activation happens strictly after the fence.
    check_activation_ready(layout, manifest)
    print("✓ Staged and verified. Asking the old server to freeze...")
    final = _post(server, "/ready",
                  {"token": token, "recipient": recipient},
                  source_ip=source_ip, cert_pin=cert_pin)
    bundle_path.write_bytes(final)
    manifest, payload = verify_bundle(identity, bundle_path)
    if manifest.get("kind") != "final":
        raise TransferError("old server did not return a final delta bundle")
    apply_bundle(layout, manifest, payload, state="verified")
    # Persist the manifest so a failed activation can be resumed on
    # this server without re-running the whole transfer.
    mfile = _manifest_file(layout)
    mfile.parent.mkdir(parents=True, exist_ok=True)
    mfile.write_text(json.dumps(manifest, sort_keys=True) + "\n",
                     encoding="utf-8")
    os.chmod(mfile, 0o600)
    # The final delta can rewrite repo files as root again; repair
    # and re-verify before activation, never declare success on
    # root-owned repositories.
    repair_and_verify_repos(layout)
    print("✓ Final delta applied. Activating this server...")
    try:
        activate_with_retry(layout, manifest)
    except TransferError as exc:
        raise TransferError(
            f"{exc}\nActivation did not finish. The old server is "
            "frozen and the final data is on this server; do NOT "
            "change DNS yet. Fix the cause above (for a busy port: "
            "ss -tlnp | grep -E ':80|:443'), then resume here with:\n"
            "  sudo python3 /usr/local/lib/moory/transfer.py "
            "resume-activation\n"
            "Or, only if this server accepted no writes, roll back "
            "on the OLD server with:\n"
            "  sudo python3 /usr/local/lib/moory/transfer.py "
            "rollback --force") from exc
    result["manifest"] = manifest
    result["active"] = True
    new_ip = detect_public_ip(layout)
    result["new_ip"] = new_ip
    print(dns_instructions(manifest, new_ip=new_ip))
    if wait_dns:
        result["public_live"] = wait_for_public(layout, manifest,
                                                new_ip=new_ip)
    return result

# ------------------------------------------- freeze / fence / cutover --
# State machine: old active -> frozen -> fenced (masked units, 503 site,
# survives reboot, kept 7 days for rollback); new staging -> verified ->
# active.  Epochs only move forward.  The old server freezes only after
# the new one has trial-decrypted, installed, cloned and verified --
# and the final delta bundle is built after the freeze so no write can
# slip between the staged bundle and cutover.
FENCE_UNITS = ["moory.service", "moory-fetch.timer", "moory-fetch.service",
               "moory-update-recovery.service",
               "moory-update-recovery-health.service",
               "moory-lab-mcp.service", "moory-lab-gateway.service",
               "moory-test-broker.service"]
ROLLBACK_KEEP_DAYS = 7


def _systemctl(layout: Layout, *args: str, check: bool = False) -> None:
    if str(layout.prefix) == "/" and shutil.which("systemctl"):
        run(["systemctl", *args], check=check, timeout=120)


def maintenance_site(layout: Layout, domain: str, https_port: int) -> None:
    """Replace the managed Moory site with a 503 maintenance page so DNS
    overlap traffic never reaches stale state (even read-only is unsafe:
    OAuth refresh, audit and git writes are writes)."""
    site = layout.p("etc/caddy/conf.d/moory.caddy")
    if site.is_file():
        backup = layout.p("etc/moory/moory.caddy.pre-transfer")
        if not backup.exists():
            backup.write_text(site.read_text())
            os.chmod(backup, 0o600)
    site.parent.mkdir(parents=True, exist_ok=True)
    site.write_text(
        f"https://{domain}:{https_port} {{\n"
        "    respond \"Moory has moved to a new server.\" 503\n}\n")
    if str(layout.prefix) == "/":
        run(["caddy", "validate", "--config", "/etc/caddy/Caddyfile"], check=False)
        run(["systemctl", "reload", "caddy"], check=False)



import contextlib as _contextlib

@_contextlib.contextmanager
def _maintenance_lock(layout):
    """Shared install/update/transfer/uninstall lock (non-blocking).

    Held only around state-changing transfer steps so a concurrent
    update cannot swap files under a freeze/import (or vice versa).
    """
    if os.environ.get("MOORY_MAINTENANCE_LOCK_HELD") == "1":
        yield
        return
    lock_path = Path(os.environ.get(
        "MOORY_MAINTENANCE_LOCK",
        str(layout.p("var/lib/moory/maintenance.lock"))))
    if lock_path.parent.is_symlink():
        raise TransferError(f"unsafe maintenance lock path: {lock_path}")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "w")
    try:
        import fcntl
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise TransferError(
                "another Moory install, update or transfer is running")
        os.environ["MOORY_MAINTENANCE_LOCK_HELD"] = "1"
        try:
            yield
        finally:
            os.environ.pop("MOORY_MAINTENANCE_LOCK_HELD", None)
    finally:
        fh.close()

def _freeze_old_locked(layout: Layout, session: dict) -> bytes:
    """Freeze + fence this server, then build the final delta bundle."""
    env = layout.install_env()
    domain = session.get("domain") or env.get("MOORY_DOMAIN", "")
    https_port = int(session.get("https_port") or env.get("MOORY_HTTPS_PORT") or 443)
    # Stop writers first; only then snapshot final state.
    for unit in FENCE_UNITS:
        _systemctl(layout, "disable", "--now", unit)
    for unit in FENCE_UNITS:
        _systemctl(layout, "mask", unit)
    layout.write_transfer_state({
        "epoch": session["epoch"], "state": "fenced",
        "fenced_at": int(time.time()),
        "rollback_until": int(time.time()) + ROLLBACK_KEEP_DAYS * 86400,
        "domain": domain, "source_commit": session.get("source_commit", ""),
    })
    session["state"] = "fenced"
    save_session(layout, session)
    plaintext = build_bundle(layout, epoch=session["epoch"],
                             allow_dirty=session["allow_dirty"],
                             include_lab=session["include_lab"], kind="final")
    if session.get("new_domain"):
        plaintext = _with_new_domain(plaintext, session["new_domain"])
    ciphertext = age_encrypt(session["bound_recipient"], plaintext)
    # Maintenance page last: the transfer route must stay up until the
    # final bundle has been handed over (daemon removes it on exit).
    maintenance_site(layout, domain, https_port)
    return ciphertext


def _rollback_old_locked(layout: Layout, *, force: bool = False,
                 runner=None) -> dict:
    """Unfence this server.  Only safe before the new server took writes;
    after that, rollback means a reverse transfer, not DNS flip-back.

    Every step is checked and the state stays "fenced" until all of
    them succeed, so a failure is loud and the same rollback can be
    retried.  (Before: a missing site backup, a failed Caddy reload
    or a failed service start were swallowed and rollback reported
    success while the site still answered 503.)"""
    state = layout.transfer_state()
    if state.get("state") != "fenced":
        raise TransferError("this server is not fenced; nothing to roll back")
    if not force:
        raise TransferError(
            "rollback is only safe if the new server has not accepted "
            "writes yet. Re-run with --force to confirm that, otherwise "
            "transfer back from the new server instead.")
    backup = layout.p("etc/moory/moory.caddy.pre-transfer")
    if not backup.is_file():
        raise TransferError(
            "rollback stopped: the pre-transfer Caddy site backup "
            f"({backup}) is missing, so the site cannot be restored "
            "automatically. This server is still fenced; restore "
            "/etc/caddy/conf.d/moory.caddy by hand, then run "
            "rollback --force again.")
    site = layout.p("etc/caddy/conf.d/moory.caddy")
    maintenance = site.read_text() if site.is_file() else ""
    # The backup was taken while the temporary /t/ route was live;
    # never resurrect that route on rollback.
    restored, _ = _CADDY_ROUTE_RE.subn("", backup.read_text())

    def sysctl(*args, check=True):
        if runner is not None:
            runner(["systemctl", *args], check=check)
        elif str(layout.prefix) == "/" and shutil.which("systemctl"):
            run(["systemctl", *args], check=check, timeout=120)

    for unit in FENCE_UNITS:
        sysctl("unmask", unit)
    site.parent.mkdir(parents=True, exist_ok=True)
    site.write_text(restored)
    _caddy_validate_reload(layout, site, maintenance, runner=runner)
    sysctl("enable", "--now", "moory.service")
    if fetch_timer_enabled(layout):
        sysctl("enable", "--now", "moory-fetch.timer")
    epoch = int(state.get("epoch", 0)) + 1
    layout.write_transfer_state({
        "epoch": epoch, "state": "active",
        "rolled_back_at": int(time.time()), "domain": state.get("domain", ""),
    })
    layout.session_file.unlink(missing_ok=True)
    domain = state.get("domain", "")
    return {"state": "active", "epoch": epoch,
            "next": ("This server is active again. If you already "
                     f"changed DNS for {domain or 'the domain'}, point "
                     "it back to THIS server now; keep the new server "
                     "off/unused. Then verify Moory answers here.")}



# ------------------------------------------------- certificate deferral --
# Regression (real transfer): Caddy started ACME issuance at cutover,
# while DNS still pointed at the old server.  Every validation failed,
# Let's Encrypt's failed-auth limit (5/hour/hostname) was burned, and
# the real certificate then took ~10 minutes after the DNS change.
# Fix: at cutover Caddy serves an internal placeholder certificate
# (MOORY_CADDY_DEFER_CERT=1, no ACME attempts at all); only when DNS
# verifiably points at THIS server is configure-caddy re-run without
# the flag, so issuance starts once, after DNS, and succeeds fast.
# A per-minute systemd timer (plus the attended wait loop and
# `transfer finish`) drives that step, so closing the terminal does
# not strand the placeholder.
CERT_WATCH_DAYS = 7



def freeze_old(layout: Layout, session: dict) -> bytes:
    with _maintenance_lock(layout):
        return _freeze_old_locked(layout, session)


def rollback_old(layout: Layout, *, force: bool = False,
                 runner=None) -> dict:
    with _maintenance_lock(layout):
        return _rollback_old_locked(layout, force=force, runner=runner)

def resolve_domain_ips(domain: str, resolver=None) -> set[str]:
    """All A/AAAA addresses DNS currently returns for domain."""
    if resolver is not None:
        return set(resolver(domain))
    import socket
    try:
        infos = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        return set()
    return {info[4][0] for info in infos}


def dns_status(domain: str, new_ip: str, resolved: set[str]) -> dict:
    """Pure DNS-vs-this-server classification for cert decisions.

    here: every resolved address is this server -> safe to request.
    mixed: this server plus other addresses (stale AAAA/A) -> ACME
    validation could still hit the old server; do not attempt yet.
    elsewhere/unknown: do not attempt (that is what burned the
    rate limit)."""
    resolved = set(resolved or set())
    if not new_ip or not resolved:
        state = "unknown"
    elif resolved == {new_ip}:
        state = "here"
    elif new_ip in resolved:
        state = "mixed"
    else:
        state = "elsewhere"
    return {"domain": domain, "state": state, "new_ip": new_ip,
            "resolved": sorted(resolved)}


def cert_watch_units() -> dict[str, str]:
    """systemd service+timer that completes the deferred certificate."""
    return {
        "moory-transfer-cert.service":
            "[Unit]\n"
            "Description=Moory transfer: request certificate after DNS\n"
            "After=network-online.target caddy.service\n\n"
            "[Service]\nType=oneshot\n"
            "ExecStart=/usr/bin/python3 "
            "/usr/local/lib/moory/transfer.py cert-watch\n",
        "moory-transfer-cert.timer":
            "[Unit]\n"
            "Description=Moory transfer certificate watch (per minute)\n\n"
            "[Timer]\nOnBootSec=60\nOnUnitActiveSec=60\n"
            "Unit=moory-transfer-cert.service\n\n"
            "[Install]\nWantedBy=timers.target\n",
    }


def install_cert_watch(layout: Layout) -> bool:
    """Install+enable the cert-watch timer.  False (caller falls back
    to immediate issuance, the old behaviour) if systemd refuses --
    a timer problem must never fail activation after the freeze."""
    if str(layout.prefix) != "/":
        return True
    try:
        unit_dir = layout.p("etc/systemd/system")
        unit_dir.mkdir(parents=True, exist_ok=True)
        for name, text in cert_watch_units().items():
            (unit_dir / name).write_text(text)
        run(["systemctl", "daemon-reload"], timeout=60)
        run(["systemctl", "enable", "--now",
             "moory-transfer-cert.timer"], timeout=60)
    except (OSError, TransferError):
        return False
    return True


def _disable_cert_watch(layout: Layout) -> None:
    if str(layout.prefix) == "/":
        run(["systemctl", "disable", "--now",
             "moory-transfer-cert.timer"], check=False, timeout=60)


def maybe_complete_certificate(layout: Layout, *, new_ip: str = "",
                               resolver=None, runner=None,
                               print_fn=print, now: int | None = None) -> dict:
    """Request the real certificate iff DNS points at this server.

    Safe to call every minute (timer), from the attended DNS wait and
    from `transfer finish`: no ACME attempt is made while DNS points
    elsewhere, is mixed, or cannot be verified.  Returns a status
    dict; the pending record lives in the transfer state."""
    if str(layout.prefix) != "/" and resolver is None \
            and runner is None and not new_ip:
        return {"state": "skipped-test-layout"}  # no real DNS/cert here
    state = layout.transfer_state()
    pending = state.get("cert_pending") or {}
    if not pending.get("domain"):
        return {"state": "not-pending"}
    now = int(time.time()) if now is None else now
    new_ip = new_ip or detect_public_ip(layout)
    runner = runner or (lambda cmd: run(cmd, check=False,
                                        timeout=300).returncode)
    # One completer at a time (timer vs attended wait vs finish).
    lock_path = layout.p("var/lib/moory/transfer-cert.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_fh = open(lock_path, "w")
    try:
        import fcntl
        try:
            fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return {"state": "locked"}
        status = dns_status(pending["domain"], new_ip,
                            resolve_domain_ips(pending["domain"],
                                               resolver))
        result = {"state": status["state"], "dns": status,
                  "certificate": "pending"}
        if status["state"] == "mixed":
            print_fn(f"Certificate NOT requested yet: DNS for "
                     f"{pending['domain']} points to this server AND "
                     f"to {', '.join(status['resolved'])}. Remove/fix "
                     "the other A/AAAA records so only "
                     f"{new_ip} remains; then issuance starts "
                     "automatically.")
            return result
        if status["state"] != "here":
            print_fn(f"Certificate waiting: DNS for "
                     f"{pending['domain']} does not point here yet "
                     f"(now: {', '.join(status['resolved']) or 'unknown'}; "
                     f"this server: {new_ip or 'unknown'}). No ACME "
                     "attempts are made before DNS moves, so no "
                     "rate limit is burned.")
            if now - int(pending.get("since", now)) > \
                    CERT_WATCH_DAYS * 86400:
                _disable_cert_watch(layout)
                result["state"] = "expired"
                print_fn("Certificate watch stopped after "
                         f"{CERT_WATCH_DAYS} days. After changing DNS "
                         "run: sudo moory transfer finish")
            return result
        if not pending.get("main_done"):
            print_fn(f"DNS for {pending['domain']} points here; "
                     "requesting the real certificate now...")
            rc = runner(["/usr/local/bin/moory-configure-caddy",
                         pending["domain"],
                         str(pending.get("port", 8787)),
                         str(pending.get("https_port", 443))])
            if rc != 0:
                print_fn("Certificate setup did not finish; it will "
                         "be retried automatically. Check: "
                         "journalctl -u caddy -n 50")
                result["state"] = "retry"
                return result
            pending["main_done"] = True
            state["cert_pending"] = pending
            layout.write_transfer_state(state)
        lab_domain = pending.get("lab_domain", "")
        if lab_domain and not pending.get("lab_done"):
            lab_status = dns_status(
                lab_domain, new_ip,
                resolve_domain_ips(lab_domain, resolver))
            if lab_status["state"] != "here":
                print_fn(f"Lab certificate waiting: DNS for "
                         f"{lab_domain} does not point here yet; "
                         "no ACME attempt made for it.")
                result["state"] = "lab-waiting"
                return result
            rc = runner(["/opt/moory/scripts/configure-lab-caddy.sh",
                         lab_domain])
            if rc != 0:
                result["state"] = "retry"
                return result
            pending["lab_done"] = True
        state.pop("cert_pending", None)
        state["cert_done"] = True
        state["cert_done_at"] = now
        layout.write_transfer_state(state)
        _disable_cert_watch(layout)
        print_fn("Certificate requested; Caddy obtains it now that "
                 "DNS points here. Next: sudo moory transfer finish")
        return {"state": "done", "dns": status, "certificate": "done"}
    finally:
        lock_fh.close()


def activate_new(layout: Layout, manifest: dict) -> None:
    """Cutover on the new server: service + Caddy (fresh certificate
    after DNS) + fetch timer.  Called only after the final bundle."""
    domain = manifest.get("new_domain") or manifest.get("domain", "")
    lab = manifest.get("lab") or {}
    cert_pending = {}
    if domain:
        cert_pending = {
            "domain": domain, "port": manifest.get("port", 8787),
            "https_port": manifest.get("https_port", 443),
            "lab_domain": lab.get("domain", "") if lab.get("enabled")
            else "",
            "since": int(time.time()),
        }
    if str(layout.prefix) != "/":
        layout.write_transfer_state({
            "epoch": manifest["epoch"], "state": "active",
            "domain": domain,
            "source_commit": manifest["source_commit"],
            "activated_at": int(time.time()),
            "fetch_timer_enabled": manifest.get("fetch_timer_enabled", False),
            "lab": manifest.get("lab", {"enabled": False}),
            "cert_pending": cert_pending,
        })
        return
    _systemctl(layout, "unmask", "moory.service")
    _systemctl(layout, "enable", "--now", "moory.service")
    # Defer ACME until DNS points here (placeholder cert meanwhile);
    # only fall back to immediate issuance if the watch timer cannot
    # be installed, so activation never depends on it.
    defer_cert = bool(domain) and install_cert_watch(layout)
    if domain:
        env = dict(os.environ)
        if defer_cert:
            env["MOORY_CADDY_DEFER_CERT"] = "1"
        run(["/usr/local/bin/moory-configure-caddy", domain,
             str(manifest.get("port", 8787)),
             str(manifest.get("https_port", 443))],
            timeout=300, env=env)
    if manifest.get("fetch_timer_enabled"):
        _systemctl(layout, "enable", "--now", "moory-fetch.timer")
    if lab.get("enabled") and lab.get("domain"):
        # Preserve transferred lab tokens/queue; fresh install would
        # rotate them and break worker/API connections.
        env = dict(os.environ, MOORY_LAB_PRESERVE="1")
        proc = subprocess.run(
            ["/opt/moory/scripts/install-lab.sh", lab["domain"]],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=900)
        if proc.returncode != 0:
            raise TransferError("lab activation failed: "
                                + _error_tail(proc.stderr, 300))
        if not defer_cert:
            # Deferred: lab site + its certificate are added by the
            # cert watch once lab DNS points here (same rate-limit
            # reason as the main domain).
            run(["/opt/moory/scripts/configure-lab-caddy.sh",
                 lab["domain"]], check=False, timeout=300)
    layout.write_transfer_state({
        "epoch": manifest["epoch"], "state": "active", "domain": domain,
        "source_commit": manifest["source_commit"],
        "activated_at": int(time.time()),
        "fetch_timer_enabled": manifest.get("fetch_timer_enabled", False),
        "lab": manifest.get("lab", {"enabled": False}),
        "cert_pending": cert_pending if defer_cert else {},
        "cert_done": not defer_cert,
    })


def dns_instructions(manifest: dict, new_ip: str = "") -> str:
    domain = manifest.get("new_domain") or manifest.get("domain", "")
    lab = manifest.get("lab") or {}
    lines = [
        "",
        "============================================================",
        "  ONE MANUAL STEP LEFT: change DNS",
        f"  Point A (and AAAA, if present) for {domain}",
        (f"  to this new server's IP: {new_ip}" if new_ip else
         "  to THIS new server's public IP address (Moory could not "
         "detect it automatically;\n  find it with: "
         "curl -4 https://api4.ipify.org)."),
    ]
    if manifest.get("new_domain"):
        lines += [
            "  NEW DOMAIN: passkey must be re-enrolled (moory oauth",
            "  enroll-passkey) and OAuth clients (ChatGPT/Claude) must",
            "  reconnect; per-agent and legacy tokens keep working.",
        ]
    if lab.get("enabled") and lab.get("domain"):
        lines.append(f"  Also point {lab['domain']} to this server (lab).")
    lines += [
        "  Certificate: NOT requested yet (that would burn the",
        "  Let's Encrypt rate limit while DNS points at the old",
        "  server). As soon as DNS points here, Moory requests it",
        "  automatically -- even if you close this terminal.",
        "  The old server is frozen/fenced and answers 503, so no",
        "  traffic can reach stale state while DNS propagates.",
        "  Keep the old server untouched for 7 days (rollback window).",
        "============================================================",
        "",
    ]
    return "\n".join(lines)


def wait_for_public(layout: Layout, manifest: dict, *,
                    timeout: int = 1800, interval: int = 20,
                    new_ip: str = "", resolver=None, completer=None,
                    opener=None, sleep=time.sleep,
                    print_fn=print) -> bool:
    """Poll until the public endpoint answers on THIS server.

    Shows the exact phase (DNS elsewhere / mixed / here, certificate
    pending / requested / live) and triggers certificate completion
    the moment DNS points here, instead of Caddy burning failed ACME
    validations against the old server.  Success means DNS reaches
    this server with a real certificate (the old one only answers
    503, the placeholder cert does not verify)."""
    domain = manifest.get("new_domain") or manifest.get("domain", "")
    if not domain or str(layout.prefix) != "/":
        return False
    port = manifest.get("https_port", 443)
    authority = domain if port == 443 else f"{domain}:{port}"
    url = f"https://{authority}/.well-known/oauth-protected-resource"
    new_ip = new_ip or detect_public_ip(layout)
    completer = completer or maybe_complete_certificate
    opener = opener or _urlreq.urlopen
    deadline = time.time() + timeout
    last_phase = ""
    print_fn(f"Waiting for DNS + certificate ({url}) ...")
    print_fn(f"Next step is yours: point {domain} to "
             f"{new_ip or 'this server (find its IP: curl -4 https://api4.ipify.org)'}. "
             "Certificate status: pending (not requested before DNS).")
    while time.time() < deadline:
        status = dns_status(domain, new_ip,
                            resolve_domain_ips(domain, resolver))
        phase = status["state"]
        if phase != last_phase:
            if phase == "elsewhere":
                print_fn(f"DNS still points to "
                         f"{', '.join(status['resolved'])}; certificate "
                         "not requested yet (no rate limit burned). "
                         f"Change DNS to {new_ip}.")
            elif phase == "mixed":
                print_fn(f"DNS points here AND to "
                         f"{', '.join(status['resolved'])}; remove the "
                         "other A/AAAA records so only "
                         f"{new_ip} remains. Certificate not requested "
                         "until then.")
            elif phase == "here":
                print_fn("DNS points to this server; requesting the "
                         "certificate now...")
            else:
                print_fn("DNS not resolvable yet; certificate pending. "
                         f"Point {domain} to {new_ip}.")
            last_phase = phase
        if phase == "here":
            completer(layout, new_ip=new_ip, resolver=resolver,
                      print_fn=print_fn)
            try:
                with opener(url, timeout=10) as resp:
                    if resp.status == 200:
                        print_fn("Certificate live; public endpoint "
                                 "answers on the new server. Next: "
                                 "sudo moory transfer finish")
                        return True
            except Exception:
                pass
        sleep(interval)
    print_fn("DNS/certificate not live yet. The certificate watch "
             "keeps checking every minute for "
             f"{CERT_WATCH_DAYS} days even if you close this "
             "terminal. After DNS lands, run: "
             "sudo moory transfer finish")
    return False


def finish_new(layout: Layout) -> dict:
    """Proof checklist on the new server before deleting the old one."""
    # If DNS has landed since cutover, request the real certificate
    # now (no-op while DNS points elsewhere).
    maybe_complete_certificate(layout)
    state = layout.transfer_state()
    checks: dict[str, bool] = {}
    checks["state_active"] = state.get("state") in ("active", "finished")
    checks["registry"] = bool(layout.projects())
    try:
        repair_and_verify_repos(layout)
        checks["repo_git_health"] = True
    except TransferError:
        checks["repo_git_health"] = False
    audit = layout.p("srv/moory/logs/audit.jsonl")
    checks["audit_present"] = audit.is_file()
    checks["identities"] = layout.p("srv/moory/state/identities.json").is_file()
    checks["oauth_state"] = layout.p("srv/moory/state/oauth.json").is_file()
    domain = state.get("domain", "")
    checks["domain"] = bool(domain)
    checks["certificate"] = str(layout.prefix) != "/" or not (
        state.get("cert_pending") or {}).get("domain")
    if str(layout.prefix) == "/" and domain:
        https_port = int(layout.install_env().get(
            "MOORY_HTTPS_PORT") or 443)
        authority = domain if https_port == 443 else \
            f"{domain}:{https_port}"
        try:
            with _urlreq.urlopen(
                    f"https://{authority}"
                    "/.well-known/oauth-protected-resource",
                    timeout=15) as resp:
                checks["public_metadata"] = resp.status == 200
        except Exception:
            checks["public_metadata"] = False
        health = run(["/usr/local/lib/moory/healthcheck.sh"], check=False,
                     timeout=120)
        checks["local_healthcheck"] = health.returncode == 0
    if (state.get("lab") or {}).get("enabled"):
        # A transferred lab must prove its queue opens as the service
        # users and both units stay up; a crash-looping lab is not a
        # finished transfer.
        if str(layout.prefix) != "/":
            checks["lab_health"] = layout.p(
                "var/lib/moory-lab/queue.sqlite").is_file()
        else:
            script = ("/opt/moory/scripts/lab-health.sh"
                      if Path("/opt/moory/scripts/lab-health.sh").is_file()
                      else "/usr/local/lib/moory/lab-health.sh")
            lab_health = run([script, "check"], check=False, timeout=120)
            checks["lab_health"] = lab_health.returncode == 0
    ok = all(checks.values())
    if ok:
        state["state"] = "finished"
        state["finished_at"] = int(time.time())
        layout.write_transfer_state(state)
        # One-time key and bundle have done their job.
        layout.p("etc/moory/transfer-age.key").unlink(missing_ok=True)
        layout.p("run/moory-transfer/bundle.age").unlink(missing_ok=True)
    warnings = []
    if state.get("new_domain"):
        warnings = [
            "new domain: re-enroll passkey (moory oauth enroll-passkey)",
            "new domain: reconnect OAuth clients (ChatGPT/Claude)",
            "new domain: update client URLs to the new domain",
        ]
    return {"ok": ok, "checks": checks, "warnings": warnings,
            "next": ("Verify Muse connects with the same token and passkey "
                     "login works, then delete the old server and rotate "
                     "the GitHub credential." if ok else
                     "Fix the failing checks; keep the old server "
                     "fenced. If certificate is false, DNS does not "
                     "point here yet (or still has other A/AAAA "
                     "records): fix DNS, wait a minute, run finish "
                     "again; no ACME attempt is made before then.")}

def _start_link_daemon(layout: Layout, info: dict) -> None:
    """Route + daemon + live verification for a fresh session.

    Raises (and the caller cleans up) instead of ever printing a
    command that would 404, hit a stale daemon, or fail reload."""
    caddy_route(layout, add=True)
    # Daemon lives only for this session, detached from the
    # menu. Stop any previous session's unit first: a stale
    # moory-transfer unit makes systemd-run fail, and that
    # failure used to be swallowed, leaving no daemon (or an
    # old one) behind the route.
    daemon_cmd = [sys.executable,
                  "/usr/local/lib/moory/transfer.py", "serve"]
    if shutil.which("systemd-run") and str(layout.prefix) == "/":
        run(["systemctl", "stop", "moory-transfer"], check=False)
        run(["systemctl", "reset-failed", "moory-transfer"],
            check=False)
        started = run(
            ["systemd-run", "--unit=moory-transfer", "--collect",
             "--quiet", *daemon_cmd], check=False)
        if started.returncode != 0:
            subprocess.Popen(daemon_cmd,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL,
                             start_new_session=True)
    else:
        subprocess.Popen(daemon_cmd, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,
                         start_new_session=True)
    # Only hand out the command once the route really
    # answers; otherwise the new server just gets a 404.
    verify_transfer_route(layout, info["domain"],
                          info["https_port"],
                          expected_epoch=info["epoch"],
                          expected_sha=_daemon_code_sha())


def transfer_status(layout: Layout, *, now: int | None = None) -> dict:
    """Owner-readable transfer state + the ONE next step.

    Status used to dump raw JSON (token hash, pins, epochs) with no
    indication of what to do next; every state now says exactly who
    acts next: the owner (only DNS / run the command / create a new
    link) or Moory itself (wait)."""
    now = int(time.time()) if now is None else now
    state = layout.transfer_state()
    session = {}
    if layout.session_file.is_file():
        try:
            session = json.loads(layout.session_file.read_text())
        except ValueError:
            session = {}
    server_state = state.get("state", "")
    session_state = session.get("state", "")
    domain = state.get("domain") or session.get("domain", "")
    expires_at = int(session.get("expires_at") or 0)
    minutes_left = max(0, (expires_at - now + 59) // 60) if expires_at else 0
    if server_state == "fenced":
        until = int(state.get("rollback_until") or 0)
        when = (time.strftime("%Y-%m-%d %H:%M", time.localtime(until))
                if until else "7 days after the transfer")
        summary = "Old server: frozen/fenced (transfer already used)."
        nxt = (f"Nothing to do here. On the NEW server only DNS + "
               f"finish remain. Rollback window until {when} "
               "(menu: Roll back, only if the new server took no writes).")
    elif session_state in ("bound", "staged-sent"):
        summary = "Transfer in progress: new server is staging/verifying."
        nxt = ("Wait for the new server to finish. If it was "
               "interrupted, run the same command there again. "
               "Do not change DNS yet.")
    elif session_state == "awaiting" and expires_at > now:
        summary = (f"Link created, waiting for the new server "
                   f"(expires in {minutes_left} min).")
        nxt = ("Run the printed command on the NEW server now. If you "
               "lost it, create a new link (the old one stops working). "
               "Do not change DNS yet.")
    elif session_state == "awaiting":
        summary = "Link expired (it was not used in time)."
        nxt = "Create a new link from the menu, then run its command."
    elif server_state in ("active", "finished") and \
            (state.get("cert_pending") or {}).get("domain"):
        summary = "New server active; certificate waiting for DNS."
        nxt = (f"ONE step is yours: point {domain} (A, and AAAA if "
               "present) to THIS server. The certificate is then "
               "requested automatically; afterwards run: "
               "sudo moory transfer finish")
    elif server_state == "finished":
        summary = "Transfer finished and verified on this server."
        nxt = ("Verify Muse connects with the same token, keep the "
               "old server untouched for 7 days, then delete it.")
    elif server_state == "active":
        summary = "This server is active."
        nxt = "Run: sudo moory transfer finish (proof checklist)."
    elif server_state == "staging":
        summary = "Staged on this server; old server is still primary."
        nxt = "Re-run the transfer command here to continue to cutover."
    else:
        summary = "No transfer in progress on this server."
        nxt = "To move Moory, choose Create link in the transfer menu."
    return {"state": server_state or "none",
            "session_state": session_state or "none",
            "domain": domain, "expires_in_minutes": minutes_left,
            "summary": summary, "next": nxt}


# ----------------------------------------------------------------- CLI --
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="moory transfer", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight", help="report what would move / needs attention")
    exp = sub.add_parser("export", help="build an age-encrypted bundle locally")
    exp.add_argument("--recipient", required=True)
    exp.add_argument("--out", required=True, type=Path)
    exp.add_argument("--epoch", type=int, default=1)
    exp.add_argument("--allow-dirty", action="store_true",
                     help="transfer dirty/unpushed clones whole instead of stopping")
    exp.add_argument("--no-lab", action="store_true")
    link = sub.add_parser("create-link", help="menu flow: one-time bootstrap link")
    link.add_argument("--allow-dirty", action="store_true")
    link.add_argument("--no-lab", action="store_true")
    link.add_argument("--new-domain", default="")
    link.add_argument("--interactive", action="store_true",
                      help="ask about dirty projects instead of stopping")
    link.add_argument("--accept-high-ttl", action="store_true",
                      help="consciously proceed despite a high DNS TTL")
    sub.add_parser("serve", help="run the loopback transfer daemon (session)")
    status_cmd = sub.add_parser("status",
                                help="show transfer state + next step")
    status_cmd.add_argument("--json", action="store_true",
                            help="machine-readable status (no secrets)")
    sub.add_parser("finish", help="proof checklist on the new server")
    sub.add_parser("cert-watch",
                   help="request deferred certificate once DNS lands")
    sub.add_parser("resume-activation",
                   help="finish an interrupted activation (new server)")
    rb = sub.add_parser("rollback", help="unfence the old server")
    rb.add_argument("--force", action="store_true",
                    help="confirm the new server took no writes")
    recv = sub.add_parser("receive", help="new-server staged receive")
    recv.add_argument("--server", required=True)
    recv.add_argument("--token", required=True)
    recv.add_argument("--source-ip", default="")
    recv.add_argument("--cert-pin", default="")
    recv.add_argument("--skip-install", action="store_true")
    recv.add_argument("--skip-clone", action="store_true")
    recv.add_argument("--staged-only", action="store_true")
    for name in ("verify", "import"):
        cmd = sub.add_parser(name, help=f"{name} an age-encrypted bundle")
        cmd.add_argument("--identity", required=True, type=Path)
        cmd.add_argument("--bundle", required=True, type=Path)
    args = parser.parse_args(argv)
    layout = Layout()
    try:
        if args.command == "preflight":
            print(json.dumps(preflight(layout), indent=2, ensure_ascii=False))
        elif args.command == "export":
            print(json.dumps(export_bundle(
                layout, args.recipient, args.out, epoch=args.epoch,
                allow_dirty=args.allow_dirty, include_lab=not args.no_lab), indent=2))
        elif args.command == "verify":
            manifest, _ = verify_bundle(args.identity, args.bundle)
            print(json.dumps({k: manifest[k] for k in
                              ("epoch", "kind", "source_commit", "domain")}, indent=2))
            print(f"OK: {len(manifest['files'])} files, checksums verified")
        elif args.command == "create-link":
            # age first, before TTL/dirty questions: if it cannot be
            # installed, stop clearly before the owner answers anything
            # and before any command exists.
            ensure_age(layout)
            allow = args.allow_dirty
            # DNS order is managed here, not left to the operator:
            # check TTL first, guide in English, and only then create
            # the link (high TTL needs conscious confirmation).
            domain = preflight(layout)["domain"]
            if domain and not ttl_gate(
                    domain, interactive=args.interactive,
                    accept_high_ttl=args.accept_high_ttl):
                print(_warn("No link created. Set TTL to 60s first, "
                            "then choose transfer again."))
                return 0
            if args.interactive and not allow:
                report = preflight(layout)
                if report["attention"]:
                    print(_warn("Uncommitted/unpushed work: "
                                + ", ".join(report["attention"])))
                    print(_info("1") + ") Stop (commit+push first)  "
                          + _info("2") + ") Transfer the dirty clone too")
                    choice = input("Choose [1]: ").strip()
                    if choice != "2":
                        print(_warn("Transfer cancelled; nothing changed."))
                        return 0
                    allow = True
            info = create_session(layout, allow_dirty=allow,
                                  include_lab=not args.no_lab,
                                  new_domain=args.new_domain)
            try:
                _start_link_daemon(layout, info)
            except Exception:
                _cleanup_failed_link(layout)
                raise
            expiry = time.strftime("%H:%M",
                                   time.localtime(info["expires_at"]))
            print("\n" + _heading("Run on the NEW server "
                                  f"(once, expires at {expiry}):") + "\n")
            print("  " + _command(info["command"]) + "\n")
            if info.get("ip_pinned"):
                print(_ok(f"✓ Direct to source IP {info['source_ip']}, "
                          "certificate pinned."))
            elif info.get("source_ip"):
                print(_warn("⚠ Certificate pin unavailable; direct IP "
                            "with normal domain checks, no pin."))
            else:
                print(_warn("⚠ Source IP not found; command uses the "
                            "domain. Do not change DNS IP yet. "
                            "(Or set MOORY_PUBLIC_IP and retry.)"))
            print(_info("Do not change DNS IP yet; the new server "
                        "will give the exact IP."))
        elif args.command == "serve":
            TransferDaemon(layout).serve()
        elif args.command == "status":
            status = transfer_status(layout)
            if args.json:
                print(json.dumps(status, indent=2))
            else:
                print(_heading("Transfer status"))
                print("  " + status["summary"])
                print(_info("Next: " + status["next"]))
        elif args.command == "cert-watch":
            out = maybe_complete_certificate(layout)
            print(json.dumps({"state": out["state"],
                              "certificate": out.get("certificate")},
                             indent=2))
        elif args.command == "finish":
            out = finish_new(layout)
            print(_heading("Transfer finish checklist"))
            for name, passed in out["checks"].items():
                print(("  ✓ " if passed else "  ✘ ") + name)
            for warning in out["warnings"]:
                print(_warn("  ⚠ " + warning))
            print(_ok("✓ Transfer verified.") if out["ok"] else
                  _warn("✘ Not finished yet."))
            print(_info("Next: " + out["next"]))
            return 0 if out["ok"] else 1
        elif args.command == "resume-activation":
            out = resume_activation(layout)
            print(json.dumps({k: out[k] for k in ("state", "epoch")},
                             indent=2))
            print(dns_instructions(out["manifest"],
                                   new_ip=detect_public_ip(layout)))
        elif args.command == "rollback":
            out = rollback_old(layout, force=args.force)
            print(_ok(f"✓ Rolled back: this server is active "
                      f"(epoch {out['epoch']})."))
            print(_info(out["next"]))
        elif args.command == "receive":
            result = receive(layout, args.server, args.token,
                             skip_install=args.skip_install,
                             skip_clone=args.skip_clone,
                             staged_only=args.staged_only,
                             source_ip=args.source_ip,
                             cert_pin=args.cert_pin)
            if args.staged_only:
                print("Staged and verified. Old server is still primary.")
        elif args.command == "import":
            manifest, payload = verify_bundle(args.identity, args.bundle)
            apply_bundle(layout, manifest, payload)
            print(f"Imported epoch {manifest['epoch']} "
                  f"({len(payload)} files) as staging state")
    except TransferError as exc:
        print(_paint(f"transfer: {exc}", "38;5;203", sys.stderr),
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
