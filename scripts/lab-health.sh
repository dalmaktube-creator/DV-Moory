#!/usr/bin/env bash
# Lab queue ownership repair + real health proof.
#
# Regression: after a transfer the restored queue.sqlite stayed
# root:root mode 660 (the lab group did not exist yet when the bundle
# was applied), so moory-lab-mcp could not open it and crash-looped
# every few seconds, burning CPU, while a momentary is-active check
# still reported success. Repair therefore runs after the lab
# users/group exist, and health means: the database really opens as
# each service user/group AND both services stay up with unchanged
# MainPID/NRestarts for a stability window longer than RestartSec.
set -Eeuo pipefail

STATE_DIR=${MOORY_LAB_STATE_DIR:-/var/lib/moory-lab}
DB=${MOORY_LAB_DB:-$STATE_DIR/queue.sqlite}
GROUP=${MOORY_LAB_GROUP:-moory-lab}
OWNER=${MOORY_LAB_OWNER:-root}
API_USER=${MOORY_LAB_API_USER:-moory-lab-api}
GW_USER=${MOORY_LAB_GW_USER:-moory-lab-gw}
SYSTEMCTL=${MOORY_LAB_SYSTEMCTL:-systemctl}
RUNUSER=${MOORY_LAB_RUNUSER:-runuser}
PYTHON=${MOORY_LAB_PYTHON:-python3}
UNITS=(moory-lab-mcp.service moory-lab-gateway.service)

fail() {
  echo "Lab health check failed: $*" >&2
  echo "Inspect with: journalctl -u moory-lab-mcp -u moory-lab-gateway -n 50 --no-pager" >&2
  exit 1
}

repair() {
  local require_db=0
  [[ ${1:-} == --require-db ]] && require_db=1
  [[ $EUID -eq 0 || -n ${MOORY_LAB_STATE_DIR:-} ]] \
    || fail "repair must run as root"
  getent group "$GROUP" >/dev/null \
    || fail "group $GROUP does not exist"
  # Compare numeric ids, not names: in restricted/sandbox
  # environments stat names can differ from the configured names
  # for the same uid/gid, which made repair chown needlessly.
  local owner_id group_id
  owner_id=$(id -u "$OWNER" 2>/dev/null) || fail "user $OWNER does not exist"
  group_id=$(getent group "$GROUP" | cut -d: -f3)
  [[ ! -L $STATE_DIR ]] || fail "$STATE_DIR is a symlink; refusing"
  # Idempotent: only touch ownership/mode when they are actually
  # wrong. Unconditional chown fails in restricted environments
  # (and needlessly churns mtime/ctime) even when already correct.
  if [[ ! -d $STATE_DIR ]] \
      || [[ $(stat -c '%u %g' "$STATE_DIR" 2>/dev/null) != "$owner_id $group_id" ]]; then
    install -d -o "$OWNER" -g "$GROUP" -m 2770 "$STATE_DIR" \
      || fail "could not repair $STATE_DIR ownership/mode"
  elif [[ $(stat -c '%a' "$STATE_DIR" 2>/dev/null) != "2770" ]]; then
    # Ownership already right: chmod only. install -d would chown
    # again, which fails in restricted environments for no gain.
    chmod 2770 "$STATE_DIR" \
      || fail "could not repair $STATE_DIR mode"
  fi
  local suffix path
  for suffix in '' -wal -shm; do
    path="$DB$suffix"
    if [[ -e $path || -L $path ]]; then
      [[ -f $path && ! -L $path ]] \
        || fail "$path is not a regular file; refusing to repair it"
      if [[ $(stat -c '%u %g' "$path" 2>/dev/null) != "$owner_id $group_id" ]]; then
        chown "$OWNER:$GROUP" "$path" \
          || fail "could not chown $path to $OWNER:$GROUP"
      fi
      if [[ $(stat -c '%a' "$path" 2>/dev/null) != "660" ]]; then
        chmod 660 "$path" || fail "could not chmod 660 $path"
      fi
    elif [[ $suffix == '' && $require_db -eq 1 ]]; then
      fail "preserved lab queue is missing: $DB"
    fi
  done
}

check_stat() {
  # Numeric ids, like repair(): stat names can differ from the
  # configured names for the same uid/gid in restricted
  # environments, which made check fail right after repair passed.
  local path=$1 want_mode=$2 mode owner_id group_id want_group_id
  local user want_owner_id
  [[ -e $path && ! -L $path ]] || fail "$path is missing or a symlink"
  read -r mode owner_id group_id < <(stat -c '%a %u %g' "$path")
  [[ $mode == "$want_mode" ]] \
    || fail "$path mode is $mode, expected $want_mode"
  want_group_id=$(getent group "$GROUP" | cut -d: -f3)
  [[ -n $want_group_id && $group_id == "$want_group_id" ]] \
    || fail "$path group id is $group_id, expected $GROUP (service group)"
  for user in "$OWNER" "$API_USER" "$GW_USER"; do
    want_owner_id=$(id -u "$user" 2>/dev/null) || continue
    [[ $owner_id == "$want_owner_id" ]] && return 0
  done
  fail "$path owner id is $owner_id, expected $OWNER/$API_USER/$GW_USER"
}

open_db_as() {
  local user=$1 quick=$2 primary
  id "$user" >/dev/null 2>&1 || fail "user $user does not exist"
  primary=$(id -gn "$user")
  [[ $primary == "$GROUP" ]] \
    || fail "user $user primary group is $primary, expected $GROUP"
  local -a cmd=("$PYTHON" - "$DB" "$quick")
  if [[ $EUID -eq 0 ]]; then
    cmd=("$RUNUSER" -u "$user" -- "${cmd[@]}")
  elif [[ $user != "$(id -un)" ]]; then
    fail "cannot prove database access as $user without root"
  fi
  "${cmd[@]}" <<'PY' || fail "queue database does not open as $user:$GROUP: $DB"
import pathlib
import sqlite3
import sys

path = pathlib.Path(sys.argv[1])
con = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=5)
try:
    con.execute("SELECT count(*) FROM sqlite_master").fetchone()
    if sys.argv[2] != "1":
        row = con.execute("PRAGMA quick_check(1)").fetchone()
        if not row or row[0] != "ok":
            raise SystemExit(f"quick_check: {row}")
finally:
    con.close()
PY
}

unit_prop() {
  "$SYSTEMCTL" show -p "$2" --value "$1" 2>/dev/null
}

snapshot() {
  local unit pid restarts
  for unit in "${UNITS[@]}"; do
    "$SYSTEMCTL" is-active --quiet "$unit" \
      || fail "$unit is not active"
    pid=$(unit_prop "$unit" MainPID)
    restarts=$(unit_prop "$unit" NRestarts)
    [[ $pid =~ ^[1-9][0-9]*$ ]] \
      || fail "$unit has no running MainPID (got '${pid:-empty}')"
    [[ $restarts =~ ^[0-9]+$ ]] \
      || fail "$unit NRestarts is unreadable (got '${restarts:-empty}')"
    printf '%s %s %s\n' "$unit" "$pid" "$restarts"
  done
}

check() {
  local stability=12 quick=0 services=1
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --stability-seconds)
        stability=${2:-}; shift 2 ;;
      --quick)
        quick=1; stability=0; shift ;;
      --no-services)
        services=0; stability=0; shift ;;
      *) fail "unknown check argument: $1" ;;
    esac
  done
  [[ $stability =~ ^[0-9]+$ ]] && (( stability <= 60 )) \
    || fail "stability seconds must be an integer 0-60"
  check_stat "$STATE_DIR" 2770
  local suffix
  for suffix in '' -wal -shm; do
    if [[ -e $DB$suffix || -L $DB$suffix ]]; then
      check_stat "$DB$suffix" 660
    elif [[ $suffix == '' ]]; then
      fail "queue database is missing: $DB"
    fi
  done
  open_db_as "$API_USER" "$quick"
  open_db_as "$GW_USER" "$quick"
  if (( ! services )); then
    echo "Lab queue: opens as $API_USER/$GW_USER:$GROUP"
    return 0
  fi
  local before after
  before=$(snapshot)
  if (( stability > 0 )); then
    sleep "$stability"
    after=$(snapshot)
    [[ $after == "$before" ]] || fail \
      "lab services are not stable over ${stability}s (crash-loop?): before [$before] after [$after]"
  fi
  echo "Lab health: queue opens as $API_USER/$GW_USER:$GROUP; services stable (${stability}s, NRestarts unchanged)"
}

case "${1:-}" in
  repair) shift; repair "$@" ;;
  check) shift; check "$@" ;;
  repair-and-check)
    shift
    if [[ ${1:-} == --require-db ]]; then repair --require-db; shift;
    else repair; fi
    check "$@" ;;
  *) echo "Usage: lab-health.sh repair [--require-db] | check [--quick] [--stability-seconds N] | repair-and-check [--require-db] [check options]" >&2; exit 2 ;;
esac
