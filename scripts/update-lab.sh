#!/usr/bin/env bash
# Update only the isolated sidecar, preserving keys, state and a rollback copy.
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run with sudo' >&2; exit 1; }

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
BASE=/opt/moory-lab
SOURCE=/opt/moory
[[ -d $BASE/app/moory && ! -L $BASE/app/moory && -x $BASE/venv/bin/python ]] || { echo 'Lab installation is incomplete' >&2; exit 1; }
[[ -f /etc/systemd/system/moory-lab-mcp.service && -f /etc/systemd/system/moory-lab-gateway.service ]] || { echo 'Lab services are missing' >&2; exit 1; }
# Self-repair queue ownership (e.g. root:root 660 after a transfer)
# before restarting, so the update itself fixes a crash-looping lab.
"$SOURCE/scripts/lab-health.sh" repair --require-db
VERSION=$($BASE/venv/bin/python -c 'import importlib.metadata; print(importlib.metadata.version("mcp"))')
[[ $VERSION == 2.1.1 ]] || { echo 'Lab SDK version mismatch; manual update required' >&2; exit 1; }
STAGE=$(mktemp -d "$BASE/.next.XXXXXXXX")
BACKUP=$(mktemp -d "$BASE/.backup.XXXXXXXX")
SWAPPED=0
rollback() {
  if (( SWAPPED )) && [[ -d $BACKUP/moory ]]; then
    if [[ -d $BASE/app/moory && ! -L $BASE/app/moory ]]; then mv "$BASE/app/moory" "$STAGE/failed-moory"; fi
    mv "$BACKUP/moory" "$BASE/app/moory"
    systemctl restart moory-lab-mcp.service moory-lab-gateway.service || true
    "$SOURCE/scripts/lab-health.sh" check \
      || echo 'Lab rollback code is also not healthy; see journalctl -u moory-lab-mcp -u moory-lab-gateway' >&2
  fi
  echo "Lab update failed. Previous code was restored when possible; backup: $BACKUP" >&2
}
on_interrupt() { rollback; exit 130; }
trap rollback ERR
trap on_interrupt INT TERM
mkdir -p "$STAGE/moory"; chmod 755 "$STAGE" "$STAGE/moory"
for file in __init__.py lab_protocol.py lab_queue.py lab_gateway.py lab_mcp.py; do
  install -m 644 "$SOURCE/src/moory/$file" "$STAGE/moory/$file"
done
PYTHONPATH="$STAGE" "$BASE/venv/bin/python" -c 'from moory.lab_mcp import create_app; from moory.lab_gateway import Gateway'
# Flag before the first mv (and trap INT/TERM): an interrupt
# between the moves must restore the old code, not leave
# $BASE/app/moory missing with both services crash-looping.
SWAPPED=1
mv "$BASE/app/moory" "$BACKUP/moory"
mv "$STAGE/moory" "$BASE/app/moory"
systemctl restart moory-lab-mcp.service moory-lab-gateway.service
# Prove the queue opens as each service user/group and both units
# stay up (MainPID/NRestarts unchanged), not just is-active once.
"$SOURCE/scripts/lab-health.sh" check
SWAPPED=0
trap - ERR INT TERM
printf 'Lab sidecar updated. Previous code saved in %s\n' "$BACKUP"
