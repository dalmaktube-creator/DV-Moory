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
cp -a "$ROOT/app/test_profiles.py" "$BACKUP/test_profiles.py" 2>/dev/null || true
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
  cp -a "$BACKUP/test_profiles.py" "$ROOT/app/test_profiles.py" 2>/dev/null || rm -f "$ROOT/app/test_profiles.py"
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
install -o moory -g moory -m 640 "$SOURCE/src/moory/test_profiles.py" "$ROOT/app/test_profiles.py"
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
install -o root -g root -m 755 "$SOURCE/scripts/transfer.py" /usr/local/lib/moory/transfer.py
sed "s|@MOORY_ROOT@|$ROOT|g" "$SOURCE/systemd/moory.service" > /etc/systemd/system/moory.service
chmod 644 /etc/systemd/system/moory.service
install -o root -g root -m 644 "$SOURCE/systemd/moory-fetch.service" /etc/systemd/system/moory-fetch.service
install -o root -g root -m 644 "$SOURCE/systemd/moory-fetch.timer" /etc/systemd/system/moory-fetch.timer
"$ROOT/venv/bin/python" -m py_compile "$ROOT/app/server.py"
systemctl daemon-reload
systemctl restart moory
# Local health always gates the update. Public health additionally gates
# it when a public endpoint is configured, so an upgrade that breaks the
# public path (for example a surviving pre-auth Caddy rule) still rolls
# back; it no longer needs the legacy token once that is disabled.
# MOORY_HEALTHCHECK_PUBLIC=0 skips the public gate (staged server whose
# DNS does not point here yet).
PUBLIC_HEALTH=0
if [[ -n ${MOORY_DOMAIN:-} && ${MOORY_CADDY_CONFIGURED:-1} != 0 ]]; then
  PUBLIC_HEALTH=1
fi
case "${MOORY_HEALTHCHECK_PUBLIC:-}" in
  0|false) PUBLIC_HEALTH=0 ;;
  1|true) PUBLIC_HEALTH=1 ;;
esac
HEALTHY=0
for attempt in {1..10}; do
  if /usr/local/lib/moory/healthcheck.sh && { [[ $PUBLIC_HEALTH -eq 0 ]] || /usr/local/lib/moory/healthcheck.sh --public; }; then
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
# Record the exact source now running (update tracks main) in install.env
# and the install manifest, preserving every other install.env key, so a
# later transfer pins to this commit. Best-effort: the update is already
# proven healthy, so a manifest failure warns instead of rolling back.
record_source_version() {
  local commit tmp_config tmp_manifest https_port
  commit=$(git -C "$SOURCE" rev-parse --verify HEAD) || return 1
  [[ $commit =~ ^[0-9a-f]{40}$ ]] || return 1
  tmp_config=$(mktemp /etc/moory/.install.env.XXXXXX) || return 1
  {
    grep -Ev '^(MOORY_SOURCE_REF|MOORY_SOURCE_COMMIT)=' "$INSTALL_CONFIG" || true
    printf 'MOORY_SOURCE_REF=main\n'
    printf 'MOORY_SOURCE_COMMIT=%s\n' "$commit"
  } > "$tmp_config" || { rm -f "$tmp_config"; return 1; }
  chown root:moory "$tmp_config"; chmod 640 "$tmp_config"
  mv "$tmp_config" "$INSTALL_CONFIG" || return 1
  https_port=${MOORY_HTTPS_PORT:-}
  if [[ -z $https_port ]]; then
    if [[ -n ${MOORY_DOMAIN:-} ]]; then https_port=443; else https_port=8443; fi
  fi
  [[ ${MOORY_DOMAIN:-} =~ ^[A-Za-z0-9.-]*$ && ${MOORY_PORT:-8787} =~ ^[0-9]+$ && $https_port =~ ^[0-9]+$ ]] || return 1
  tmp_manifest=$(mktemp /etc/moory/.install-manifest.XXXXXX) || return 1
  {
    printf '{\n'
    printf '  "schema": 1,\n'
    printf '  "source_ref": "main",\n'
    printf '  "source_commit": "%s",\n' "$commit"
    printf '  "root": "%s",\n' "$ROOT"
    printf '  "port": %s,\n' "${MOORY_PORT:-8787}"
    printf '  "domain": "%s",\n' "${MOORY_DOMAIN:-}"
    printf '  "https_port": %s,\n' "$https_port"
    printf '  "unattended": false,\n'
    printf '  "installed_at": "%s"\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '}\n'
  } > "$tmp_manifest" || { rm -f "$tmp_manifest"; return 1; }
  chown root:moory "$tmp_manifest"; chmod 640 "$tmp_manifest"
  mv "$tmp_manifest" /etc/moory/install-manifest.json
}
record_source_version || echo "WARNING: Moory updated, but recording the source version in the install manifest failed." >&2
if [[ -f /etc/systemd/system/moory-lab-mcp.service ]]; then
  if ! "$SOURCE/scripts/update-lab.sh"; then
    echo "WARNING: Moory updated, but the lab sidecar update failed. Check its logs and service status; rollback may have been attempted." >&2
  fi
fi
printf '\033[38;5;82m✔ Moory updated successfully.\033[0m\n'
