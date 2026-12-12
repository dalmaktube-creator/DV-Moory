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


def run(cmd: list[str], *, check: bool = True, timeout: int = 120,
        input_bytes: bytes | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, input=input_bytes, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout)
    if check and proc.returncode != 0:
        raise TransferError(
            f"command failed ({proc.returncode}): {cmd[0]} "
            f"{proc.stderr.decode(errors='replace').strip()[:400]}")
    return proc


# ---------------------------------------------------------------- age --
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
                       ("etc/moory-lab", 0o700)):
        path = layout.p(dest)
        if path.is_dir():
            os.chmod(path, mode)
    if os.geteuid() == 0 and str(layout.prefix) == "/":
        _restore_owners(layout, payload)
    layout.write_transfer_state({
        "epoch": manifest["epoch"], "state": state,
        "source_commit": manifest["source_commit"],
        "domain": manifest.get("domain", ""), "kind": manifest.get("kind"),
        "applied_at": int(time.time()),
        "fetch_timer_enabled": manifest.get("fetch_timer_enabled", False),
        "lab": manifest.get("lab", {"enabled": False}),
    })


def _restore_owners(layout: Layout, payload: dict[str, bytes]) -> None:
    import pwd
    def uid(name):
        try:
            return pwd.getpwnam(name).pw_uid, pwd.getpwnam(name).pw_gid
        except KeyError:
            return None
    moory = uid("moory")
    lab_api = uid("moory-lab-api")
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
                if lab_api:
                    os.chown(target, 0, lab_api[1])
        except OSError:
            pass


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
        elif args.command == "import":
            manifest, payload = verify_bundle(args.identity, args.bundle)
            apply_bundle(layout, manifest, payload)
            print(f"Imported epoch {manifest['epoch']} "
                  f"({len(payload)} files) as staging state")
    except TransferError as exc:
        print(f"transfer: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
