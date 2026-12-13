#!/usr/bin/env bash
# Experimental, explicitly opt-in side-by-side installation.
# Does not modify Caddy, Moory, their credentials, or host firewall.
set -Eeuo pipefail
umask 022
[[ $EUID -eq 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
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
for file in __init__.py lab_protocol.py lab_queue.py lab_gateway.py lab_mcp.py; do
  install -m 644 "$SOURCE/src/moory/$file" "$STAGE/app/moory/$file"
done
python3 -m venv "$STAGE/venv"
"$STAGE/venv/bin/python" -m pip install -r "$SOURCE/requirements.lock"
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
