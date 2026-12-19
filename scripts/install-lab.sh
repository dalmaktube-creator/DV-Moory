#!/usr/bin/env bash
# Experimental, explicitly opt-in side-by-side installation.
# Does not modify Caddy, Moory, their credentials, or host firewall.
set -Eeuo pipefail
umask 022
[[ $EUID -eq 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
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
DOMAIN=${1:-}
[[ $DOMAIN =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && $DOMAIN == *.* && $DOMAIN != *..* && ${#DOMAIN} -le 253 ]] || { echo 'Provide a valid lab domain.' >&2; exit 2; }
SOURCE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
# Transfer mode: tokens/queue were restored from the old server inside
# the encrypted bundle; preserve them so worker/API connections survive.
PRESERVE=${MOORY_LAB_PRESERVE:-0}
if [[ $PRESERVE == 1 ]]; then
  [[ -f /etc/moory-lab/api.token && -f /etc/moory-lab/worker.key ]] || { echo 'Preserve mode requires restored lab tokens.' >&2; exit 1; }
  [[ ! -e /opt/moory-lab ]] || { echo 'Refusing to overwrite existing /opt/moory-lab' >&2; exit 1; }
else
  for path in /opt/moory-lab /etc/moory-lab /var/lib/moory-lab /etc/systemd/system/moory-lab-mcp.service /etc/systemd/system/moory-lab-gateway.service; do
    [[ ! -e $path && ! -L $path ]] || { echo "Refusing to overwrite existing $path" >&2; exit 1; }
  done
  for user in moory-lab-api moory-lab-gw; do
    if id "$user" >/dev/null 2>&1; then echo "Account $user already exists; stop and inspect it." >&2; exit 1; fi
  done
  if getent group moory-lab >/dev/null; then echo 'Group moory-lab already exists; stop and inspect it.' >&2; exit 1; fi
fi
for port in 8790 8791; do
  if ss -lntH "sport = :$port" | grep -q .; then echo "Port $port is already in use." >&2; exit 1; fi
done
STAGE=$(mktemp -d /opt/.moory-lab-stage.XXXXXXXX)
chmod 755 "$STAGE"
# Only delete the directory created by this invocation, never existing files.
cleanup() { [[ -n ${STAGE:-} && $STAGE == /opt/.moory-lab-stage.* && -d $STAGE ]] && rm -rf -- "$STAGE" || true; }
trap cleanup EXIT
mkdir -p "$STAGE/app/moory"
chmod 755 "$STAGE/app" "$STAGE/app/moory"
for file in __init__.py lab_protocol.py lab_queue.py lab_gateway.py lab_live.py lab_mcp.py; do
  install -m 644 "$SOURCE/src/moory/$file" "$STAGE/app/moory/$file"
done
python3 -m venv "$STAGE/venv"
"$STAGE/venv/bin/python" -m pip install --require-hashes -r "$SOURCE/requirements.lock"
"$STAGE/venv/bin/python" -m pip check
# Stamp which dependency lock built this venv, so update-lab can
# reuse it while the lock is unchanged and rebuild when it moves.
printf '%s %s\n' "$(sha256sum "$SOURCE/requirements.lock" | cut -d' ' -f1)" \
  "$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')" \
  > "$STAGE/venv/.moory-deps"
"$STAGE/venv/bin/python" -m py_compile "$STAGE/app/moory/"*.py
# No system state is touched until dependencies and syntax checks succeed.
getent group moory-lab >/dev/null || groupadd --system moory-lab
id moory-lab-api >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin --gid moory-lab moory-lab-api
id moory-lab-gw >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin --gid moory-lab moory-lab-gw
install -d -o root -g moory-lab -m 2770 /var/lib/moory-lab
# Preserved queue files were restored before the lab group existed,
# so they can still be root:root 660 and unreadable by the services
# (crash-loop). Repair ownership now that users/group exist.
if [[ $PRESERVE == 1 ]]; then
  "$SOURCE/scripts/lab-health.sh" repair --require-db
else
  "$SOURCE/scripts/lab-health.sh" repair
fi
install -d -o root -g root -m 700 /etc/moory-lab
if [[ $PRESERVE != 1 ]]; then
python3 - <<'PY'
import os, secrets
from pathlib import Path
for name, value in [('api.token', secrets.token_urlsafe(32)), ('worker.key', secrets.token_hex(32))]:
    fd=os.open('/etc/moory-lab/'+name, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
    with os.fdopen(fd,'w') as f: f.write(value+'\n')
PY
fi
mv -- "$STAGE" /opt/moory-lab; STAGE=''
sed "s/@LAB_DOMAIN@/$DOMAIN/g" "$SOURCE/systemd/lab/moory-lab-mcp.service" > /etc/systemd/system/moory-lab-mcp.service
install -m 644 "$SOURCE/systemd/lab/moory-lab-gateway.service" /etc/systemd/system/moory-lab-gateway.service
chmod 644 /etc/systemd/system/moory-lab-mcp.service
systemctl daemon-reload
systemctl enable --now moory-lab-mcp.service moory-lab-gateway.service
# Real proof, not a momentary is-active: queue opens as each service
# user/group and both units stay up (MainPID/NRestarts unchanged).
if ! "$SOURCE/scripts/lab-health.sh" check; then
  echo 'Lab services failed the health check; stopping them so they cannot crash-loop.' >&2
  systemctl disable --now moory-lab-mcp.service moory-lab-gateway.service || true
  exit 1
fi
printf '\nLab services are loopback-only. Existing Moory and Caddy were not changed.\n'
printf 'TLS proxy setup and an isolated guest are still required; see docs/laptop-lab.\n'
printf 'Credentials are stored privately in /etc/moory-lab and are NOT printed.\n'
