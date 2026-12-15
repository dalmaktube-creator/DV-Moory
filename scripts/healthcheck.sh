#!/usr/bin/env bash
set -Eeuo pipefail
# Local health (default): service, local listener, local OAuth metadata,
# registry and audit checks only. It needs neither the legacy token nor
# a public domain/DNS, so it works before cutover, without a domain, and
# after the legacy token is disabled.
# Public health (--public, or MOORY_HEALTHCHECK_PUBLIC=1): additionally
# checks the public HTTPS endpoint. The unauthenticated and metadata
# checks always run; authenticated MCP checks run only while the legacy
# token is enabled and present, and are skipped (not failed) once it is
# disabled, so disabling legacy never breaks the health gate.
MODE=local
case "${MOORY_HEALTHCHECK_PUBLIC:-}" in
  1|true) MODE=public ;;
  ''|0|false) ;;
  *) echo "MOORY_HEALTHCHECK_PUBLIC must be 0, 1, true or false" >&2; exit 1 ;;
esac
while [[ $# -gt 0 ]]; do
  case "$1" in
    --local) MODE=local; shift ;;
    --public) MODE=public; shift ;;
    -h|--help)
      echo "Usage: healthcheck.sh [--local|--public]"
      echo "Default is --local (no legacy token or public endpoint needed)."
      exit 0 ;;
    *) echo "Unknown healthcheck argument: $1" >&2; exit 1 ;;
  esac
done

INSTALL_CONFIG=/etc/moory/install.env
if [[ -r $INSTALL_CONFIG ]]; then
  set -a
  source "$INSTALL_CONFIG"
  set +a
fi
ROOT=${MOORY_ROOT:-/srv/moory}
PORT=${MOORY_PORT:-8787}
DOMAIN=${MOORY_DOMAIN:-}
HTTPS_PORT=${MOORY_HTTPS_PORT:-443}

FAILURES=0
fail() { printf 'FAILED: %s\n' "$1" >&2; FAILURES=$((FAILURES + 1)); }

# Caddy is only expected when a domain is configured and endpoint setup
# was not explicitly skipped (staged installs record
# MOORY_CADDY_CONFIGURED=0 until DNS/cutover). Legacy installs without
# the flag and with a domain keep the old expectation.
CADDY_EXPECTED=0
if [[ -n $DOMAIN && ${MOORY_CADDY_CONFIGURED:-1} != 0 ]]; then
  CADDY_EXPECTED=1
fi

printf 'Moory service: '
if state=$(systemctl is-active moory 2>/dev/null); then
  echo "${state:-active}"
else
  echo "${state:-inactive}"
  fail "moory service is not active"
fi
printf 'Caddy service: '
if [[ $CADDY_EXPECTED -eq 1 ]]; then
  if state=$(systemctl is-active caddy 2>/dev/null); then
    echo "${state:-active}"
  else
    echo "${state:-inactive}"
    fail "caddy service is not active"
  fi
else
  echo "not expected (no configured public endpoint)"
fi
printf 'Moory autostart: '; systemctl is-enabled moory || true
printf 'Caddy autostart: '
if [[ $CADDY_EXPECTED -eq 1 ]]; then systemctl is-enabled caddy || true; else echo "not expected"; fi
printf 'MCP listener on port %s: ' "$PORT"; ss -lnt 2>/dev/null | grep -q "127.0.0.1:${PORT}" && echo listening || echo unavailable
# Self-heal registry ownership: a root rewrite (activation rollback
# on the real server) left projects.json root:root 640 and the
# service crash-looped on PermissionError while this check, running
# as root, still called it readable.  Repair like logs/repos, then
# prove readability as the service user itself.
if [[ ${EUID} -eq 0 && -d $ROOT/config && ! -L $ROOT/config ]]; then
  install -d -o root -g moory -m 750 "$ROOT/config" || true
  if [[ -f $ROOT/config/projects.json && ! -L $ROOT/config/projects.json ]]; then
    chown root:moory "$ROOT/config/projects.json" 2>/dev/null || true
    chmod 640 "$ROOT/config/projects.json" 2>/dev/null || true
  fi
  for policy_file in /etc/moory/test-execution.json /etc/moory/test-resources.json; do
    if [[ -f $policy_file && ! -L $policy_file ]]; then
      chown root:moory "$policy_file" 2>/dev/null || true
      chmod 640 "$policy_file" 2>/dev/null || true
    fi
  done
fi
printf 'Projects registry: '
if command -v runuser >/dev/null && id moory >/dev/null 2>&1; then
  if runuser -u moory -- test -r "$ROOT/config/projects.json"; then
    echo readable
  else
    echo unavailable
    fail "projects registry is not readable by moory"
  fi
else
  test -r "$ROOT/config/projects.json" && echo readable || echo unavailable
fi
# Test execution (phase 2b) is off by default; only an enabled policy
# makes broker health a gate, so a disabled broker never fails updates.
printf 'Test execution: '
policy_enabled=0
if [[ -f /etc/moory/test-execution.json ]]; then
  if python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("enabled") is True else 1)' /etc/moory/test-execution.json 2>/dev/null; then
    policy_enabled=1
  elif ! python3 -c 'import json,sys; json.load(open(sys.argv[1]))' /etc/moory/test-execution.json 2>/dev/null; then
    fail "test execution policy is not valid JSON"
  fi
fi
# Prove the real client path, not just that root can see a socket:
# the broker unit creates /run/moory-test-broker as root:root 750
# (RuntimeDirectory), so a root:moory 660 socket inside it was still
# unreachable for the moory service user and every run_tests call
# failed broker_unavailable while this check said "enabled".
# Self-heal the directory group like the registry above, then ping
# the broker as moory itself (peer-uid checked broker-side).
broker_socket=${MOORY_TEST_BROKER_SOCKET:-/run/moory-test-broker/broker.sock}
broker_dir=$(dirname "$broker_socket")
if [[ ${EUID} -eq 0 && -d $broker_dir && ! -L $broker_dir ]]; then
  chown root:moory "$broker_dir" 2>/dev/null || true
  chmod 750 "$broker_dir" 2>/dev/null || true
fi
broker_ping() {
  local ping_code='import json,socket,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(2)
s.connect(sys.argv[1]); s.sendall(b"{\"action\": \"ping\"}\n")
data=b""
while b"\n" not in data:
    chunk=s.recv(4096)
    if not chunk: break
    data+=chunk
resp=json.loads(data.decode())
sys.exit(0 if resp.get("ok") is True and resp.get("enabled") is True else 1)'
  if [[ ${EUID} -eq 0 ]] && command -v runuser >/dev/null && id moory >/dev/null 2>&1; then
    runuser -u moory -- python3 -c "$ping_code" "$broker_socket" 2>/dev/null
  elif [[ $(id -un 2>/dev/null) == moory ]]; then
    python3 -c "$ping_code" "$broker_socket" 2>/dev/null
  else
    return 1
  fi
}
if [[ $policy_enabled -eq 1 ]]; then
  if systemctl is-active --quiet moory-test-broker && broker_ping; then
    echo enabled
  else
    echo "enabled but broker unavailable"
    fail "test broker is enabled but not active or not reachable by moory"
  fi
else
  echo disabled
fi
printf 'Lab sidecar: '
if [[ -f /etc/systemd/system/moory-lab-mcp.service ]]; then
  # Self-heal queue ownership (root:root 660 after a transfer made
  # the lab crash-loop) and prove the DB opens as the service
  # users. Full stability gating lives in install-lab/update-lab,
  # so a broken lab never rolls back the main Moory update; it is
  # reported loudly here instead of staying silent.
  if [[ ${EUID} -eq 0 && -x /usr/local/lib/moory/lab-health.sh ]]; then
    if lab_out=$(/usr/local/lib/moory/lab-health.sh repair-and-check --quick --no-services 2>&1); then
      echo 'queue opens as service users'
    else
      echo 'NOT healthy'
      printf '%s\n' "$lab_out" >&2
      echo 'WARNING: lab sidecar is not healthy; see journalctl -u moory-lab-mcp -u moory-lab-gateway' >&2
    fi
  else
    echo 'installed (health not checked without root/lab-health.sh)'
  fi
else
  echo 'not installed'
fi
printf 'GitHub authentication: '; test -r "$ROOT/config/github-auth.env" && echo configured || echo unavailable
# Recompiling the whole server module on every poll attempt burns
# the single core the service is starting on. The updater already
# py_compiles every module before restart; a .pyc newer than the
# source proves that exact source compiled, so only compile when
# the source is newer than every cached bytecode file.
server_pyc=$(ls -t "$ROOT"/app/__pycache__/server.*.pyc 2>/dev/null | head -n 1 || true)
if [[ -n $server_pyc && $server_pyc -nt $ROOT/app/server.py ]]; then
  echo 'Python source: valid'
elif "$ROOT/venv/bin/python" -m py_compile "$ROOT/app/server.py" 2>/dev/null; then
  echo 'Python source: valid'
else
  fail "Python source does not compile"
fi

# Local endpoint: the MCP gate must reject unauthenticated requests and
# OAuth discovery must answer on the loopback listener. Neither needs a
# token, a domain, DNS or a certificate.
LOCAL_ENDPOINT="http://127.0.0.1:${PORT}/mcp"
# Loopback answers in milliseconds once the listener is up; a 2s
# cap with a 1s connect cap fails a still-starting service fast so
# the caller's 1s poll can retry, instead of burning 5s per check.
local_unauth_code=$(curl -sS --connect-timeout 1 --max-time 2 -o /dev/null -w '%{http_code}' "$LOCAL_ENDPOINT" 2>/dev/null || true)
[[ $local_unauth_code == 401 ]] || fail "local endpoint must reject unauthenticated requests"
local_metadata=$(curl --fail-with-body -sS --connect-timeout 1 --max-time 2 "http://127.0.0.1:${PORT}/.well-known/oauth-protected-resource/mcp" 2>/dev/null) || fail "local OAuth protected-resource metadata request"
grep -q 'authorization_servers' <<<"${local_metadata:-}" || fail "local OAuth protected-resource metadata response"
# The /connect page lives in oauth.py, not server.py: an update that
# left a stale oauth module beside a new server passed every check
# above while /connect answered 404. Gate on the page itself, locally
# and (below) publicly, so a partial update can never report success.
local_connect=$(curl --fail-with-body -sS --connect-timeout 1 --max-time 2 "http://127.0.0.1:${PORT}/connect" 2>/dev/null) || fail "local connect page request (/connect must not 404)"
grep -q 'Connect an AI to Moory' <<<"${local_connect:-}" || fail "local connect page response"

python3 -c 'import json,sys; from pathlib import Path; data=json.load(open(sys.argv[1], encoding="utf-8")); root=Path(sys.argv[2]).resolve(); assert isinstance(data,dict) and len(data)<=50; assert all(root in Path(v["path"]).resolve().parents for v in data.values())' "$ROOT/config/projects.json" "$ROOT/repos" || fail "projects registry validation"
# Self-heal migration: updaters before the logs-ownership fix set
# $ROOT/logs to root:root 700 at the start of an update, before the
# fixed updater could be installed, so the fix could never apply
# itself. When run as root (the update gate), restore the ownership
# the service needs, then verify audit writability as before.
if [[ ${EUID} -eq 0 && -d $ROOT/logs && ! -L $ROOT/logs ]]; then
  install -d -o moory -g moory -m 750 "$ROOT/logs" || true
fi
# Same self-heal for repository ownership: a transfer before the
# ownership fix cloned projects as root, and the running updater is
# still the old copy, so only this healthcheck (installed from the
# downloaded source before the update gate) can repair it on the
# first fixed update. The cheap top-level check keeps the 1s health
# poll fast; the full repair runs only when a repo is mis-owned.
if [[ ${EUID} -eq 0 && -d $ROOT/repos && ! -L $ROOT/repos ]]; then
  repos_misowned=0
  [[ $(stat -c '%U:%G' "$ROOT/repos" 2>/dev/null) == moory:moory ]] \
    || repos_misowned=1
  if (( ! repos_misowned )); then
    for repo_dir in "$ROOT"/repos/*/; do
      [[ -d $repo_dir && ! -L ${repo_dir%/} ]] || continue
      if [[ $(stat -c '%U:%G' "$repo_dir" 2>/dev/null) != moory:moory ]]; then
        repos_misowned=1; break
      fi
    done
  fi
  if (( repos_misowned )); then
    find "$ROOT/repos" \( ! -user moory -o ! -group moory \) \
      -exec chown -h moory:moory {} + \
      || fail "repository ownership could not be repaired"
  fi
fi
if command -v runuser >/dev/null; then
  runuser -u moory -- test -w "$ROOT/logs/audit.jsonl" || fail "audit log is not writable by moory"
else
  test -w "$ROOT/logs/audit.jsonl" || fail "audit log is not writable"
fi
systemctl is-enabled --quiet moory || fail "moory is not enabled; the MCP service will not survive a reboot"
if [[ $CADDY_EXPECTED -eq 1 ]]; then
  systemctl is-enabled --quiet caddy || fail "caddy is not enabled; the public endpoint will not survive a reboot"
fi

if [[ $MODE == public ]]; then
  AUTHORITY=$DOMAIN
  [[ $HTTPS_PORT == 443 ]] || AUTHORITY="${DOMAIN}:${HTTPS_PORT}"
  TOKEN_FILE=/etc/moory/caddy.env
  AUTH_HEADER=$(mktemp)
  trap 'rm -f "$AUTH_HEADER"' EXIT
  if [[ -z $DOMAIN ]]; then
    fail "public health check requires a configured domain"
  else
    ENDPOINT="https://${AUTHORITY}/mcp"
    unauth_code=$(curl -sS --connect-timeout 2 --max-time 5 -o /dev/null -w '%{http_code}' "$ENDPOINT" 2>/dev/null || true)
    [[ $unauth_code == 401 ]] || fail "public endpoint must reject unauthenticated requests"
    # OAuth discovery is unauthenticated by design. If the pre-auth Caddy
    # Bearer-only rule survived the upgrade it returns 401 here even though
    # legacy-token MCP calls below still pass, so check it explicitly:
    # per-agent tokens and the whole OAuth flow depend on it being gone.
    # The old updater installs this healthcheck from the pulled source, so
    # this gate also applies to upgrades driven by the pre-auth updater.
    metadata=$(curl --fail-with-body -sS --connect-timeout 2 --max-time 5 "https://${AUTHORITY}/.well-known/oauth-protected-resource/mcp" 2>/dev/null) || fail "OAuth protected-resource metadata request (pre-auth Caddy rule may still block per-agent/OAuth auth)"
    grep -q 'authorization_servers' <<<"${metadata:-}" || fail "OAuth protected-resource metadata response"
    connect_page=$(curl --fail-with-body -sS --connect-timeout 2 --max-time 5 "https://${AUTHORITY}/connect" 2>/dev/null) || fail "public connect page request (/connect must not 404)"
    grep -q 'Connect an AI to Moory' <<<"${connect_page:-}" || fail "public connect page response"
    case "${MOORY_LEGACY_TOKEN_DISABLED:-}" in
      1|true)
        echo 'Legacy token disabled: authenticated public MCP checks skipped'
        ;;
      *)
        TOKEN=
        if [[ -r $TOKEN_FILE ]]; then
          TOKEN=$(sed -n 's/^MOORY_TOKEN=//p' "$TOKEN_FILE" | tail -n 1)
        fi
        if [[ -z $TOKEN ]]; then
          fail "legacy token configuration is missing for authenticated public checks"
        else
          # The token travels in a 600 header file, never in argv.
          printf 'Authorization: Bearer %s\n' "$TOKEN" > "$AUTH_HEADER"; chmod 600 "$AUTH_HEADER"; unset TOKEN
          MCP_ACCEPT='Accept: application/json, text/event-stream'
          initialize=$(curl --fail-with-body -sS --connect-timeout 2 --max-time 5 -H @"$AUTH_HEADER" -H "$MCP_ACCEPT" -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"moory-health","version":"1"}}}' "$ENDPOINT" 2>/dev/null) || fail "MCP initialize request"
          grep -q 'protocolVersion' <<<"${initialize:-}" || fail "MCP initialize response"
          tools=$(curl --fail-with-body -sS --connect-timeout 2 --max-time 5 -H @"$AUTH_HEADER" -H "$MCP_ACCEPT" -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' "$ENDPOINT" 2>/dev/null) || fail "MCP tools/list request"
          grep -q 'list_projects' <<<"${tools:-}" || fail "MCP tools/list response"
          github=$(curl --fail-with-body -sS --max-time 10 -H @"$AUTH_HEADER" -H "$MCP_ACCEPT" -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"github_health","arguments":{}}}' "$ENDPOINT" 2>/dev/null) || fail "GitHub health request"
          grep -Eq 'Authentication: ok|"authentication"[[:space:]]*:[[:space:]]*"ok"|\\"authentication\\"[[:space:]]*:[[:space:]]*\\"ok\\"' <<<"${github:-}" || fail "GitHub authentication health"
        fi
        ;;
    esac
  fi
fi

(( FAILURES == 0 )) || { printf 'Health check failed with %s problem(s).\n' "$FAILURES" >&2; exit 1; }
if [[ $MODE == public ]]; then
  printf 'End-to-end health: valid\n'
else
  printf 'Local health: valid\n'
fi
