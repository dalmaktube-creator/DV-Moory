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
umask 022
# Power loss between the swap moves can leave app/moory or the venv
# missing with the previous copy in a .backup.* directory; put it
# back instead of declaring the lab incomplete forever.
for orphan in "$BASE"/.venv-next.*; do
  [[ -e $orphan && ! -L $orphan ]] && rm -rf "$orphan"
done
if [[ ! -d $BASE/app/moory || ! -x $BASE/venv/bin/python ]]; then
  for backup_dir in $(ls -dt "$BASE"/.backup.* 2>/dev/null); do
    [[ -d $backup_dir && ! -L $backup_dir ]] || continue
    if [[ ! -d $BASE/app/moory && -d $backup_dir/moory ]]; then
      mkdir -p "$BASE/app"
      mv "$backup_dir/moory" "$BASE/app/moory"
      echo "Recovered lab code from interrupted update backup $backup_dir" >&2
    fi
    if [[ ! -x $BASE/venv/bin/python && -d $backup_dir/venv ]]; then
      rm -rf "$BASE/venv"
      mv "$backup_dir/venv" "$BASE/venv"
      echo "Recovered lab venv from interrupted update backup $backup_dir" >&2
    fi
    break
  done
fi
[[ -d $BASE/app/moory && ! -L $BASE/app/moory && -x $BASE/venv/bin/python ]] || { echo 'Lab installation is incomplete' >&2; exit 1; }
[[ -f /etc/systemd/system/moory-lab-mcp.service && -f /etc/systemd/system/moory-lab-gateway.service ]] || { echo 'Lab services are missing' >&2; exit 1; }
[[ -f $SOURCE/requirements.lock && -f $SOURCE/systemd/lab/moory-lab-mcp.service && -f $SOURCE/systemd/lab/moory-lab-gateway.service ]] || { echo 'Lab update source is incomplete' >&2; exit 1; }
# The lab domain lives only in the installed MCP unit; read it back
# so the refreshed unit keeps serving the same public name.
LAB_DOMAIN=$(sed -n 's/.*--public-domain[= ]\([A-Za-z0-9.-]*\).*/\1/p' \
  /etc/systemd/system/moory-lab-mcp.service | head -n 1)
[[ $LAB_DOMAIN =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && $LAB_DOMAIN == *.* && $LAB_DOMAIN != *..* ]] \
  || { echo 'Could not read a valid lab domain from the installed unit; manual update required' >&2; exit 1; }
# Self-repair queue ownership (e.g. root:root 660 after a transfer)
# before restarting, so the update itself fixes a crash-looping lab.
"$SOURCE/scripts/lab-health.sh" repair --require-db
# Dependencies follow requirements.lock, never a hard-coded SDK
# version: the old `mcp == 2.1.1` gate made every future lock bump
# fail the lab update forever.  The venv is reused only when its
# stamp proves it was built from exactly this lock on this Python
# and pip check passes; otherwise a fresh venv is staged beside the
# live one (a pip failure cannot corrupt the running environment)
# and swapped in with the code and units.
LOCK_HASH=$(sha256sum "$SOURCE/requirements.lock" | cut -d' ' -f1)
PYTHON_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
REUSE_VENV=0
if [[ -r $BASE/venv/.moory-deps \
    && $(cat "$BASE/venv/.moory-deps") == "$LOCK_HASH $PYTHON_VERSION" ]] \
    && "$BASE/venv/bin/pip" check >/dev/null 2>&1; then
  REUSE_VENV=1
fi
STAGE=$(mktemp -d "$BASE/.next.XXXXXXXX")
BACKUP=$(mktemp -d "$BASE/.backup.XXXXXXXX")
NEXT_VENV=""
SWAPPED=0
rollback() {
  [[ -z $NEXT_VENV ]] || rm -rf "$NEXT_VENV"
  if (( SWAPPED )) && [[ -d $BACKUP/moory ]]; then
    if [[ -d $BASE/app/moory && ! -L $BASE/app/moory ]]; then mv "$BASE/app/moory" "$STAGE/failed-moory"; fi
    mv "$BACKUP/moory" "$BASE/app/moory"
    if [[ -d $BACKUP/venv ]]; then
      rm -rf "$BASE/venv"
      mv "$BACKUP/venv" "$BASE/venv"
    fi
    for unit in moory-lab-mcp.service moory-lab-gateway.service; do
      if [[ -f $BACKUP/$unit ]]; then
        install -m 644 "$BACKUP/$unit" "/etc/systemd/system/$unit"
      fi
    done
    systemctl daemon-reload || true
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
for file in __init__.py lab_protocol.py lab_queue.py lab_gateway.py lab_live.py lab_mcp.py; do
  install -m 644 "$SOURCE/src/moory/$file" "$STAGE/moory/$file"
done
# Refresh both units from source (hardening changes must reach an
# existing lab, not only fresh installs), staged for the swap.
sed "s/@LAB_DOMAIN@/$LAB_DOMAIN/g" "$SOURCE/systemd/lab/moory-lab-mcp.service" > "$STAGE/moory-lab-mcp.service"
install -m 644 "$SOURCE/systemd/lab/moory-lab-gateway.service" "$STAGE/moory-lab-gateway.service"
chmod 644 "$STAGE/moory-lab-mcp.service"
grep -q "@LAB_DOMAIN@" "$STAGE/moory-lab-mcp.service" \
  && { echo 'Lab unit template was not fully rendered' >&2; exit 1; }
if (( REUSE_VENV )); then
  PYTHONPATH="$STAGE" "$BASE/venv/bin/python" -c 'from moory.lab_mcp import create_app; from moory.lab_gateway import Gateway; from moory.lab_live import LiveSession'
else
  NEXT_VENV=$(mktemp -d "$BASE/.venv-next.XXXXXXXX")
  chmod 755 "$NEXT_VENV"
  python3 -m venv "$NEXT_VENV"
  "$NEXT_VENV/bin/pip" install --require-hashes -r "$SOURCE/requirements.lock"
  "$NEXT_VENV/bin/pip" check
  chmod -R a+rX "$NEXT_VENV"
  printf '%s %s\n' "$LOCK_HASH" "$PYTHON_VERSION" > "$NEXT_VENV/.moory-deps"
  PYTHONPATH="$STAGE" "$NEXT_VENV/bin/python" -c 'from moory.lab_mcp import create_app; from moory.lab_gateway import Gateway; from moory.lab_live import LiveSession'
fi
for unit in moory-lab-mcp.service moory-lab-gateway.service; do
  cp -a "/etc/systemd/system/$unit" "$BACKUP/$unit"
done
# Flag before the first mv (and trap INT/TERM): an interrupt
# between the moves must restore the old code, venv and units, not
# leave $BASE/app/moory missing with both services crash-looping.
SWAPPED=1
mv "$BASE/app/moory" "$BACKUP/moory"
mv "$STAGE/moory" "$BASE/app/moory"
if (( ! REUSE_VENV )); then
  mv "$BASE/venv" "$BACKUP/venv"
  STAGED_VENV=$NEXT_VENV
  mv "$NEXT_VENV" "$BASE/venv"
  NEXT_VENV=""
  # Console scripts keep the staging path in their shebangs;
  # rewrite those paths (same relocation as the main updater).
  python3 - "$STAGED_VENV" "$BASE/venv" <<'PYEOF'
import os
import sys

old, new = sys.argv[1].encode(), sys.argv[2].encode()
bin_dir = os.path.join(sys.argv[2], "bin")
for name in os.listdir(bin_dir):
    path = os.path.join(bin_dir, name)
    if os.path.islink(path) or not os.path.isfile(path):
        continue
    with open(path, "rb") as handle:
        data = handle.read()
    if old not in data:
        continue
    if not (data.startswith(b"#!") or name.startswith("activate")):
        continue
    with open(path, "wb") as handle:
        handle.write(data.replace(old, new))
PYEOF
  "$BASE/venv/bin/pip" --version >/dev/null
  "$BASE/venv/bin/pip" check >/dev/null
fi
install -m 644 "$STAGE/moory-lab-mcp.service" /etc/systemd/system/moory-lab-mcp.service
install -m 644 "$STAGE/moory-lab-gateway.service" /etc/systemd/system/moory-lab-gateway.service
systemctl daemon-reload
systemctl restart moory-lab-mcp.service moory-lab-gateway.service
# Prove the queue opens as each service user/group and both units
# stay up (MainPID/NRestarts unchanged), not just is-active once.
"$SOURCE/scripts/lab-health.sh" check
SWAPPED=0
trap - ERR INT TERM
# The old venv is the only bulky part of the backup; the previous
# code and units stay for inspection, like before.
rm -rf "$BACKUP/venv" "$STAGE"
printf 'Lab sidecar updated. Previous code saved in %s\n' "$BACKUP"
