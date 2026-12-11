#!/usr/bin/env bash
set -Eeuo pipefail
[[ ${EUID} -eq 0 ]] || { echo "Run: sudo moory update" >&2; exit 1; }
SOURCE=/opt/moory
INSTALL_CONFIG=/etc/moory/install.env
[[ -r $INSTALL_CONFIG ]] || { echo "Moory install configuration was not found" >&2; exit 1; }
set -a
source "$INSTALL_CONFIG"
set +a
ROOT=${MOORY_ROOT:-/srv/moory}
[[ $ROOT =~ ^/srv/[A-Za-z0-9][A-Za-z0-9._-]{1,63}$ && ! -L $ROOT ]] || { echo "Unsafe Moory root" >&2; exit 1; }
[[ -d $SOURCE/.git ]] || { echo "Moory source checkout was not found at /opt/moory" >&2; exit 1; }
# The auth identity/OAuth stores live in state/ and the unit grants it
# writable; create it before anything can restart the service, so an
# upgrade from a pre-auth install cannot die on a missing directory.
install -d -o moory -g moory -m 750 "$ROOT/state"
BACKUP=$(mktemp -d /root/moory-update-backup.XXXXXX)
NEXT_VENV=$(mktemp -d "$ROOT/.venv-next.XXXXXX")
PREVIOUS_VENV="$ROOT/.venv-previous"
VENV_SWAPPED=0
rm -rf "$PREVIOUS_VENV"
cp -a "$ROOT/app/server.py" "$BACKUP/server.py"
cp -a "$ROOT/app/identity.py" "$BACKUP/identity.py" 2>/dev/null || true
cp -a "$ROOT/app/oauth.py" "$BACKUP/oauth.py" 2>/dev/null || true
cp -a /usr/local/bin/moory "$BACKUP/moory"
cp -a /usr/local/bin/moory-setup "$BACKUP/moory-setup"
cp -a /usr/local/bin/moory-configure-caddy "$BACKUP/moory-configure-caddy"
cp -a /usr/local/lib/moory "$BACKUP/lib-moory"
cp -a /etc/systemd/system/moory.service "$BACKUP/moory.service"
rollback() {
  rm -rf "$NEXT_VENV"
  if (( VENV_SWAPPED )); then
    rm -rf "$ROOT/venv"
    mv "$PREVIOUS_VENV" "$ROOT/venv"
  fi
  cp -a "$BACKUP/server.py" "$ROOT/app/server.py"
  cp -a "$BACKUP/identity.py" "$ROOT/app/identity.py" 2>/dev/null || true
  cp -a "$BACKUP/oauth.py" "$ROOT/app/oauth.py" 2>/dev/null || true
  cp -a "$BACKUP/moory" "$BACKUP/moory-setup" "$BACKUP/moory-configure-caddy" /usr/local/bin/
  rm -rf /usr/local/lib/moory
  cp -a "$BACKUP/lib-moory" /usr/local/lib/moory
  cp -a "$BACKUP/moory.service" /etc/systemd/system/moory.service
  systemctl daemon-reload
  systemctl restart moory 2>/dev/null || true
}
trap rollback ERR
git -C "$SOURCE" fetch --prune origin
git -C "$SOURCE" pull --ff-only origin main
python3 -m venv "$NEXT_VENV"
chmod 755 "$NEXT_VENV"
"$NEXT_VENV/bin/pip" install -r "$SOURCE/requirements.lock"
"$NEXT_VENV/bin/python" -m py_compile "$SOURCE/src/moory/server.py"
mv "$ROOT/venv" "$PREVIOUS_VENV"
mv "$NEXT_VENV" "$ROOT/venv"
VENV_SWAPPED=1
# Virtualenv console scripts retain the absolute path used when they were
# created. Invoke pip through the relocated interpreter and force-reinstall
# packages so generated entry-point shebangs are rewritten for the final path.
"$ROOT/venv/bin/python" -m pip install --force-reinstall -r "$SOURCE/requirements.lock"
install -o moory -g moory -m 640 "$SOURCE/src/moory/server.py" "$ROOT/app/server.py"
install -o moory -g moory -m 640 "$SOURCE/src/moory/identity.py" "$ROOT/app/identity.py"
install -o moory -g moory -m 640 "$SOURCE/src/moory/oauth.py" "$ROOT/app/oauth.py"
install -d -o moory -g moory -m 750 "$ROOT/state"
install -o root -g root -m 755 "$SOURCE/scripts/moory" /usr/local/bin/moory
install -o root -g root -m 755 "$SOURCE/scripts/moory-setup" /usr/local/bin/moory-setup
install -o root -g root -m 755 "$SOURCE/scripts/configure-caddy.sh" /usr/local/bin/moory-configure-caddy
install -o root -g root -m 755 "$SOURCE/scripts/update.sh" /usr/local/lib/moory/update.sh
install -o root -g root -m 755 "$SOURCE/scripts/import-quick-repos.py" /usr/local/lib/moory/import-quick-repos.py
install -o root -g root -m 755 "$SOURCE/scripts/uninstall.sh" /usr/local/lib/moory/uninstall.sh
install -o root -g root -m 755 "$SOURCE/scripts/healthcheck.sh" /usr/local/lib/moory/healthcheck.sh
install -o root -g root -m 755 "$SOURCE/scripts/migrate-caddy-auth.sh" /usr/local/lib/moory/migrate-caddy-auth.sh
install -o root -g root -m 755 "$SOURCE/scripts/fetch.sh" /usr/local/lib/moory/fetch.sh
install -o root -g root -m 755 "$SOURCE/scripts/restore.sh" /usr/local/lib/moory/restore.sh
sed "s|@MOORY_ROOT@|$ROOT|g" "$SOURCE/systemd/moory.service" > /etc/systemd/system/moory.service
chmod 644 /etc/systemd/system/moory.service
install -o root -g root -m 644 "$SOURCE/systemd/moory-fetch.service" /etc/systemd/system/moory-fetch.service
install -o root -g root -m 644 "$SOURCE/systemd/moory-fetch.timer" /etc/systemd/system/moory-fetch.timer
"$ROOT/venv/bin/python" -m py_compile "$ROOT/app/server.py"
systemctl daemon-reload
systemctl restart moory
HEALTHY=0
for attempt in {1..10}; do
  if /usr/local/lib/moory/healthcheck.sh; then
    HEALTHY=1
    break
  fi
  sleep 3
done
if (( HEALTHY != 1 )); then
  echo "Updated runtime failed end-to-end health checks; restoring the previous runtime" >&2
  trap - ERR
  rollback
  exit 1
fi
rm -rf "$PREVIOUS_VENV"
VENV_SWAPPED=0
rm -rf "$BACKUP"; trap - ERR
if [[ -f /etc/systemd/system/moory-lab-mcp.service ]]; then
  if ! "$SOURCE/scripts/update-lab.sh"; then
    echo "WARNING: Moory updated, but the lab sidecar update failed. Check its logs and service status; rollback may have been attempted." >&2
  fi
fi
printf '\033[38;5;82m✔ Moory updated successfully.\033[0m\n'
