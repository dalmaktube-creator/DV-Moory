#!/usr/bin/env bash
# Opt-in: add a separate site. Never replace the existing Moory site.
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
DOMAIN=${1:-}; CFG=/etc/caddy/Caddyfile
[[ $DOMAIN =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && $DOMAIN == *.* && $DOMAIN != *..* && ${#DOMAIN} -le 253 ]] || { echo 'Invalid domain' >&2; exit 1; }
[[ -f $CFG && ! -L $CFG ]] || { echo 'Expected a regular Caddyfile; no changes made' >&2; exit 1; }
[[ -f /etc/systemd/system/moory-lab-mcp.service && -f /etc/systemd/system/moory-lab-gateway.service ]] || { echo 'Install the lab first' >&2; exit 1; }
CONFIG_DOMAIN=$(sed -n 's/^ExecStart=.* --public-domain //p' /etc/systemd/system/moory-lab-mcp.service)
[[ $CONFIG_DOMAIN == "$DOMAIN" ]] || { echo 'Domain differs from lab configuration; no changes made' >&2; exit 1; }
systemctl is-active --quiet caddy || { echo 'Caddy is not active; no changes made' >&2; exit 1; }
# A service with a different configuration path must not be modified.
systemctl show caddy -p ExecStart --value | grep -q -- '--config /etc/caddy/Caddyfile' || { echo 'Unknown Caddy configuration path; no changes made' >&2; exit 1; }
command -v flock >/dev/null || { echo 'flock is required; no changes made' >&2; exit 1; }
install -d -o root -g root -m 700 /var/lib/moory
exec 9>/var/lib/moory/lab-caddy.lock; flock -n 9 || { echo 'Another lab Caddy operation is running' >&2; exit 1; }
# Refuse any existing exact or wildcard host match, including imported files.
python3 - "$CFG" "$DOMAIN" <<'PY'
import fnmatch,json,subprocess,sys
p=subprocess.run(['caddy','adapt','--config',sys.argv[1],'--adapter','caddyfile'],capture_output=True,text=True)
if p.returncode: raise SystemExit('Cannot inspect Caddy; no changes made')
try: data=json.loads(p.stdout)
except ValueError: raise SystemExit('Cannot parse Caddy; no changes made')
domain=sys.argv[2].lower()
def visit(obj):
    if isinstance(obj,dict):
        if isinstance(obj.get('host'),list):
            for host in obj['host']:
                if isinstance(host,str) and fnmatch.fnmatchcase(domain,host.lower()):
                    raise SystemExit('Domain already exists in Caddy; no changes made')
        for value in obj.values(): visit(value)
    elif isinstance(obj,list):
        for value in obj: visit(value)
visit(data)
PY
ORIGINAL=$(sha256sum "$CFG" | cut -d' ' -f1)
TMP=$(mktemp /etc/caddy/.moory-lab-candidate.XXXXXXXX)
cleanup() { [[ -n ${TMP:-} && -f $TMP ]] && rm -f -- "$TMP" || true; }
trap cleanup EXIT
cp -p "$CFG" "$TMP"
cat >> "$TMP" <<CONFIG

# BEGIN MOORY LAB (managed separately; does not modify existing sites)
$DOMAIN {
    handle /mcp {
        request_body {
            max_size 150KB
        }
        reverse_proxy 127.0.0.1:8790
    }
    handle /lab/v1/* {
        request_body {
            max_size 132KB
        }
        # Poll/result plus the live WebSocket (/lab/v1/live, wss on 443):
        # Caddy proxies the upgrade automatically; flush_interval -1
        # keeps live frames unbuffered.
        reverse_proxy 127.0.0.1:8791 {
            flush_interval -1
        }
    }
    handle {
        respond "not found" 404
    }
}
# END MOORY LAB
CONFIG
if ! caddy validate --config "$TMP" --adapter caddyfile >/dev/null 2>&1; then echo 'Caddy validation failed; original unchanged' >&2; exit 1; fi
[[ $(sha256sum "$CFG" | cut -d' ' -f1) == "$ORIGINAL" ]] || { echo 'Caddyfile changed concurrently; no changes made' >&2; exit 1; }
BACKUP=$(mktemp /root/moory-lab-caddy-backup.XXXXXXXX); cp -p "$CFG" "$BACKUP"; chmod 600 "$BACKUP"
CANDIDATE=$(sha256sum "$TMP" | cut -d' ' -f1)
mv -f -- "$TMP" "$CFG"; TMP=''
if ! systemctl reload caddy; then
  if [[ $(sha256sum "$CFG" | cut -d' ' -f1) == "$CANDIDATE" ]]; then
    # Backup is retained. Restore into the original directory before rename.
    RESTORE=$(mktemp /etc/caddy/.moory-lab-restore.XXXXXXXX)
    cp -p "$BACKUP" "$RESTORE"
    chmod --reference="$CFG" "$RESTORE"; chown --reference="$CFG" "$RESTORE"
    mv -f -- "$RESTORE" "$CFG"
    systemctl reload caddy || true
  else
    echo 'Caddyfile changed during reload; automatic rollback skipped.' >&2
  fi
  echo "Reload failed; backup saved: $BACKUP" >&2
  exit 1
fi
echo "Lab site configured. Existing site blocks were preserved; backup: $BACKUP"
echo "Certificate issuance may take time. Test HTTPS before connecting any worker."
