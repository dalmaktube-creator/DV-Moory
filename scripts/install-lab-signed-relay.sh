#!/usr/bin/env bash
# Update the isolated lab relay only; never changes project checkout or keys.
# Fetches two source files pinned to an immutable commit and verified hashes.
set -Eeuo pipefail
umask 027
[[ $EUID -eq 0 ]] || { echo 'ERROR: run as root' >&2; exit 1; }
BASE=/opt/moory-lab
LIVE="$BASE/app/moory"
COMMIT=0890497c311d74282cea6fff0404590ecd5bc05e
ORIGIN="https://raw.githubusercontent.com/dalmaktube-creator/DV-Moory/$COMMIT/src/moory"
[[ -d "$LIVE" && ! -L "$LIVE" && -x "$BASE/venv/bin/python" ]] || { echo 'ERROR: lab sidecar is missing or is a symlink' >&2; exit 1; }
for file in lab_protocol.py lab_mcp.py; do [[ -f "$LIVE/$file" && ! -L "$LIVE/$file" ]] || { echo "ERROR: unsafe file $file" >&2; exit 1; }; done
command -v curl >/dev/null; command -v flock >/dev/null
exec 9>/run/lock/moory-lab-signed-update.lock
flock -n 9 || { echo 'ERROR: another update is running' >&2; exit 1; }
old_proto=$(sha256sum "$LIVE/lab_protocol.py" | cut -d' ' -f1)
old_mcp=$(sha256sum "$LIVE/lab_mcp.py" | cut -d' ' -f1)
new_proto=01f9d4e6fa63f387affb1cacc4629954a0e118b204681160cca092008ef47eeb
new_mcp=49841e0052135cca431976a6b7f38cad054ddafde7630b38d48e3fa58ca1ed7c
if [[ $old_proto == "$new_proto" && $old_mcp == "$new_mcp" ]]; then echo 'Already updated.'; exit 0; fi
[[ $old_proto == a5c9e0e724f83f9d6a41fa473f7d14d4d135ab943a5b4346595373601e484a4d && $old_mcp == 0389b07d87ff684e615dfa92a5d5c856a525a1e5f6d6790a5abee92c7e4f2054 ]] || { echo 'ERROR: installed relay differs from the tested baseline; no changes made.' >&2; exit 1; }
stage=$(mktemp -d "$BASE/.signed-next.XXXXXXXX")
backup=$(mktemp -d "$BASE/.signed-backup.XXXXXXXX")
swapped=0
cleanup(){ [[ -d "$stage" && ! -L "$stage" ]] && rm -rf -- "$stage" || true; }
rollback(){
  local code=$?
  if (( swapped )); then
    [[ -d "$LIVE" && ! -L "$LIVE" ]] && mv "$LIVE" "$stage/failed-moory" || true
    if [[ -d "$backup/moory" && ! -e "$LIVE" ]]; then mv "$backup/moory" "$LIVE"; fi
    systemctl restart moory-lab-mcp.service moory-lab-gateway.service || true
  fi
  echo "ERROR: update failed (code $code); rollback attempted. Backup: $backup" >&2
  exit "$code"
}
trap cleanup EXIT
trap rollback ERR
cp -a "$LIVE" "$stage/moory"
for file in lab_protocol.py lab_mcp.py; do
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --max-time 45 "$ORIGIN/$file" -o "$stage/$file"
  if [[ $file == lab_protocol.py ]]; then expected=$new_proto; else expected=$new_mcp; fi
  [[ $(sha256sum "$stage/$file" | cut -d' ' -f1) == "$expected" ]] || { echo "ERROR: hash mismatch for $file" >&2; false; }
  install -m 644 "$stage/$file" "$stage/moory/$file"
done
PYTHONPATH="$stage" "$BASE/venv/bin/python" -c 'from moory.lab_mcp import create_app; from moory.lab_gateway import Gateway'
mv "$LIVE" "$backup/moory"
swapped=1
mv "$stage/moory" "$LIVE"
systemctl restart moory-lab-mcp.service moory-lab-gateway.service
systemctl is-active --quiet moory-lab-mcp.service
systemctl is-active --quiet moory-lab-gateway.service
swapped=0
trap - ERR
echo "Lab relay updated. Backup: $backup"
