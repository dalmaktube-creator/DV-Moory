#!/usr/bin/env bash
set -Eeuo pipefail
[[ ${EUID} -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
# One install/update at a time: concurrent maintenance can swap the
# venv, app and units under each other. The lock is held on fd 9 for
# the whole process; child installers inherit the marker (and fd), so
# bootstrap -> installer and update -> lab update do not deadlock.
acquire_maintenance_lock() {
  [[ ${MOORY_MAINTENANCE_LOCK_HELD:-} == 1 ]] && return 0
  command -v flock >/dev/null 2>&1 || {
    echo "flock is required; no changes made" >&2; exit 1; }
  # /run/lock is not reliably writable by root on every host (it can
  # be a sticky, host-owned directory in a container), which made
  # option 5 fail before the update even started. Keep the lock in
  # Moory's own root-only state directory instead.
  local lock=${MOORY_MAINTENANCE_LOCK:-/var/lib/moory/maintenance.lock}
  local lock_dir=${lock%/*}
  [[ $lock_dir != "$lock" && ! -L $lock_dir ]] || {
    echo "Unsafe Moory maintenance lock path: $lock" >&2; exit 1; }
  if [[ ! -d $lock_dir ]]; then
    if [[ $EUID -eq 0 ]]; then
      install -d -o root -g root -m 700 "$lock_dir"
    else
      mkdir -p "$lock_dir"
    fi
  fi
  exec 9>"$lock"
  flock -n 9 || {
    echo "Another Moory install or update is already running." >&2
    exit 1; }
  export MOORY_MAINTENANCE_LOCK_HELD=1
}
acquire_maintenance_lock
INSTALL_CONFIG=/etc/moory/install.env
[[ -r $INSTALL_CONFIG ]] || { echo "Moory install configuration was not found" >&2; exit 1; }
set -a
source "$INSTALL_CONFIG"
set +a
ROOT=${MOORY_ROOT:-/srv/moory}
PROJECTS_FILE="$ROOT/config/projects.json"
[[ $ROOT =~ ^/srv/[A-Za-z0-9][A-Za-z0-9._-]{1,63}$ && ! -L $ROOT ]] || { echo "Unsafe Moory root" >&2; exit 1; }
ARCHIVE=${1:-}
if [[ -z $ARCHIVE ]]; then
  printf 'Backup archive path: '
  read -r ARCHIVE
fi
ARCHIVE=$(realpath -e "$ARCHIVE")
[[ -f $ARCHIVE && ! -L $ARCHIVE ]] || { echo "Backup archive is invalid" >&2; exit 1; }
[[ $(basename "$ARCHIVE") =~ ^moory-backup-[0-9]{8}-[0-9]{6}\.tar\.gz$ ]] || { echo "Unexpected backup filename" >&2; exit 1; }
[[ $ARCHIVE == /root/* ]] || { echo "Backup must be stored under /root" >&2; exit 1; }
if tar -tzf "$ARCHIVE" | grep -Ev '^(config/)?projects\.json$|^config/$' | grep -q .; then
  echo "Backup contains unexpected files" >&2
  exit 1
fi
TMP=$(mktemp -d /root/moory-restore.XXXXXX)
trap 'rm -rf "$TMP"' EXIT
tar --no-same-owner --no-same-permissions -xzf "$ARCHIVE" -C "$TMP"
RESTORED="$TMP/config/projects.json"
[[ -f $RESTORED ]] || RESTORED="$TMP/projects.json"
[[ -f $RESTORED ]] || { echo "Projects registry is missing from backup" >&2; exit 1; }
python3 - "$RESTORED" "$ROOT" <<'PY'
import json, re, sys
from pathlib import Path
registry = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
root = Path(sys.argv[2]).resolve()
repos = (root / "repos").resolve()
if not isinstance(registry, dict) or len(registry) > 50:
    raise SystemExit("Invalid projects registry")
for name, config in registry.items():
    if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", name):
        raise SystemExit("Invalid project name")
    if not isinstance(config, dict):
        raise SystemExit("Invalid project configuration")
    repo = str(config.get("repo", ""))
    branch = str(config.get("branch", ""))
    path = Path(str(config.get("path", ""))).resolve()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise SystemExit("Invalid repository")
    if not re.fullmatch(r"[A-Za-z0-9._/-]+", branch) or ".." in branch:
        raise SystemExit("Invalid branch")
    if path == repos or repos not in path.parents:
        raise SystemExit("Project path is outside the repositories directory")
print("Backup registry validation passed")
PY
BACKUP="$PROJECTS_FILE.before-restore-$(date +%Y%m%d-%H%M%S)"
cp -a "$PROJECTS_FILE" "$BACKUP"
install -d -o root -g moory -m 750 "$ROOT/config"
install -o root -g moory -m 640 "$RESTORED" "$PROJECTS_FILE"
# Poll the health gate (60s, like update/activation): a single instant
# check right after restart fails a still-starting healthy service.
wait_healthy() {
  local deadline=$((SECONDS + 60)) out=""
  while (( SECONDS < deadline )); do
    if out=$(/usr/local/lib/moory/healthcheck.sh 2>&1); then
      printf '%s\n' "$out"
      return 0
    fi
    systemctl is-failed --quiet moory.service 2>/dev/null && break
    sleep 1
  done
  printf '%s\n' "$out" >&2
  return 1
}
if ! systemctl restart moory.service || ! wait_healthy; then
  echo "Restore health check failed; rolling back registry" >&2
  install -d -o root -g moory -m 750 "$ROOT/config"
  install -o root -g moory -m 640 "$BACKUP" "$PROJECTS_FILE"
  if systemctl restart moory.service && wait_healthy; then
    echo "Rollback complete: previous registry restored and Moory is healthy" >&2
  else
    echo "Rollback could not prove Moory healthy. Inspect: journalctl -u moory -n 50 --no-pager" >&2
  fi
  exit 1
fi
trap - EXIT
rm -rf "$TMP"
echo "Registry restored and health check passed"
