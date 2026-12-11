#!/usr/bin/env bash
# Migrate a pre-auth Caddy site config to in-app authentication.
#
# Before per-agent identity, Caddy rejected every request without the
# legacy shared Bearer token. That rule also blocks per-agent tokens and
# the whole OAuth flow, and the pre-auth updater never reconfigures
# Caddy -- so the unit runs this before start. It removes only the exact
# legacy rule, adds X-Forwarded-For when missing, validates, and reloads
# Caddy. Idempotent: once migrated (or when no Moory site exists) it is
# a no-op. On validation failure the original file is restored and the
# script exits nonzero, so an upgrade rolls back instead of half-applying.
set -Eeuo pipefail

# Root is required for the real paths; an explicit MOORY_CADDY_CONF
# override is the test harness pointing at a scratch file.
if [[ -z ${MOORY_CADDY_CONF:-} && ${EUID} -ne 0 ]]; then
  echo "migrate-caddy-auth: must run as root" >&2
  exit 1
fi

CONF=${MOORY_CADDY_CONF:-/etc/caddy/conf.d/moory.caddy}
CADDYFILE=${MOORY_CADDYFILE:-/etc/caddy/Caddyfile}
TOKEN_ENV=${MOORY_CADDY_ENV:-/etc/moory/caddy.env}

[[ -f $CONF && ! -L $CONF ]] || exit 0
grep -q '@unauthorized' "$CONF" || exit 0
if ! grep -Eq '^[[:space:]]*@unauthorized not header Authorization "Bearer \{\$MOORY_TOKEN\}"[[:space:]]*$' "$CONF"; then
  echo "migrate-caddy-auth: $CONF has an unrecognized @unauthorized rule; not touching it" >&2
  exit 1
fi

BACKUP="${CONF}.pre-auth-migration"
[[ -e $BACKUP ]] || cp -a "$CONF" "$BACKUP"

TMP=$(mktemp "$(dirname "$CONF")/.moory.caddy.XXXXXX")
trap 'rm -f "$TMP"' EXIT
ADD_XFF=1
grep -q 'header_up X-Forwarded-For' "$CONF" && ADD_XFF=0
awk -v add_xff="$ADD_XFF" '
  /@unauthorized/ { next }
  /respond @unauthorized 401/ { next }
  {
    print
    if (add_xff && !done && /header_up Host/) {
      indent = $0
      sub(/[^[:space:]].*$/, "", indent)
      print indent "header_up X-Forwarded-For {remote_host}"
      done = 1
    }
  }
' "$CONF" > "$TMP"
chmod --reference="$CONF" "$TMP"
chown --reference="$CONF" "$TMP"
mv "$TMP" "$CONF"
trap - EXIT

if command -v caddy >/dev/null 2>&1 && [[ -f $CADDYFILE ]]; then
  if [[ -r $TOKEN_ENV ]]; then
    set -a
    # shellcheck disable=SC1090
    source "$TOKEN_ENV"
    set +a
  fi
  if ! caddy validate --config "$CADDYFILE" >/dev/null 2>&1; then
    cp -a "$BACKUP" "$CONF"
    echo "migrate-caddy-auth: Caddy validation failed; restored $CONF" >&2
    exit 1
  fi
fi

if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet caddy 2>/dev/null; then
  systemctl reload caddy 2>/dev/null || systemctl restart caddy
fi
echo "migrate-caddy-auth: removed pre-auth Caddy Bearer rule from $CONF (auth is enforced inside Moory)"
