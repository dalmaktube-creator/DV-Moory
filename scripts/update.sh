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
# Boot recovery modes, run by the moory-update-recovery units that
# moory.service pulls in (Wants=) on every start: --recover-at-boot
# restores the previous version before moory starts, and
# --recover-health proves the restored service healthy afterwards.
# Both are gated on the interrupted-update journal (the units carry
# ConditionPathExists, re-checked here), so a healthy install with
# no journal is never touched. Recovery does not need the source
# checkout: the journal backup is the previous version.
RECOVERY_MODE=""
case "${1:-}" in
  --recover-at-boot) RECOVERY_MODE=boot ;;
  --recover-health) RECOVERY_MODE=health ;;
  "") ;;
  *) echo "Unknown argument: $1" >&2; exit 2 ;;
esac
if [[ -n $RECOVERY_MODE ]]; then
  EARLY_JOURNAL=${MOORY_UPDATE_JOURNAL:-/var/lib/moory/update-journal/journal}
  # No journal: nothing was interrupted; exit before taking the
  # maintenance lock or creating anything.
  [[ -e $EARLY_JOURNAL || -L $EARLY_JOURNAL ]] || exit 0
else
  [[ -d $SOURCE/.git ]] || { echo "Moory source checkout was not found at /opt/moory" >&2; exit 1; }
fi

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
    if [[ -n ${RECOVERY_MODE:-} ]]; then
      # An install/update is running and owns the journal; the
      # recovery units are also pulled in by the moory restart an
      # update performs mid-flight. Leave recovery to the lock
      # holder instead of failing or interfering.
      echo "Moory maintenance is already running; leaving update recovery to it."
      exit 0
    fi
    echo "Another Moory install or update is already running." >&2
    exit 1; }
  export MOORY_MAINTENANCE_LOCK_HELD=1
}
acquire_maintenance_lock

# Quiet update output: the full log goes to a size-capped file under
# $ROOT/logs/update (newest 5 files, 5 MiB total, 1 MiB each; older
# logs are deleted automatically), while the terminal shows only two
# honest step bars -- Download and Install. Percentages count real,
# named steps that have finished; they are never estimated from time.
# Where a step has no measurable progress, a gentle spinner shows it
# is still running. Non-terminal output gets plain lines, no colour
# and no animation. If the log helper is missing (partial manual
# install), fall back to the old verbose output rather than block.
UPDATE_LOG_HELPER=/usr/local/lib/moory/update-log.py
[[ -r $UPDATE_LOG_HELPER ]] || UPDATE_LOG_HELPER="$SOURCE/scripts/update-log.py"
UPDATE_LOG=""
UPDATE_LOG_PID=""
UPDATE_CHILD_PID=""
UPDATE_TTY=0
[[ -t 1 && -z ${NO_COLOR:-} ]] && UPDATE_TTY=1
DOWNLOAD_TOTAL=2
INSTALL_TOTAL=8
SPINNER_FRAMES='|/-\'
SPINNER_INDEX=0

if [[ -z $RECOVERY_MODE && -r $UPDATE_LOG_HELPER ]]; then
  UPDATE_LOG_DIR="$ROOT/logs/update"
  # $ROOT/logs itself must stay owned by moory: the service writes
  # logs/audit.jsonl there and the health check verifies that. Only
  # the update-log subdirectory is root-only.
  install -d -o moory -g moory -m 750 "$ROOT/logs"
  install -d -o root -g root -m 700 "$UPDATE_LOG_DIR"
  python3 "$UPDATE_LOG_HELPER" prune "$UPDATE_LOG_DIR" || true
  UPDATE_LOG="$UPDATE_LOG_DIR/update-$(date -u +%Y%m%dT%H%M%SZ)-$$.log"
  exec 3>&1 4>&2
  exec > >(python3 "$UPDATE_LOG_HELPER" cap-write "$UPDATE_LOG") 2>&1
  UPDATE_LOG_PID=$!
elif [[ -n $RECOVERY_MODE ]]; then
  # Recovery output goes to the systemd journal only: no update
  # log, no bars. fd 3 (the terminal copy of say()) is discarded
  # so each line is printed exactly once.
  exec 3>/dev/null 4>&2
else
  exec 3>&1 4>&2
fi
early_update_error() {
  local status=$?
  trap - ERR INT TERM
  printf '✘ Update failed before it started (exit %s).\n' "$status" >&4
  if [[ -n $UPDATE_LOG ]]; then
    printf 'Full update log: %s\n' "$UPDATE_LOG" >&4
  fi
  exit "$status"
}
trap early_update_error ERR INT TERM

# Status goes to the real terminal (fd 3) and into the log.
say() { printf '%s\n' "$*" >&3; printf '%s\n' "$*"; }
warn_terminal() { printf '%s\n' "$*" >&3; printf '%s\n' "$*"; }

bar_term_width() {
  # Real terminal width: COLUMNS if exported, else ask the tty
  # itself (stty/tput). A phone terminal (Termius) is only about
  # 40-50 columns; the old fixed 28-char bar made the whole line
  # wrap, so every animation frame landed on a fresh line instead
  # of rewriting the same line.
  local width=${COLUMNS:-}
  if [[ ! $width =~ ^[0-9]+$ ]] || (( width < 10 )); then
    # fd 3 is the real terminal; stdout goes to the log file.
    width=$(stty size <&3 2>/dev/null | awk '{print $2}')
  fi
  if [[ ! $width =~ ^[0-9]+$ ]] || (( width < 10 )); then
    width=$(stty size </dev/tty 2>/dev/null | awk '{print $2}')
  fi
  if [[ ! $width =~ ^[0-9]+$ ]] || (( width < 10 )); then
    width=$(tput cols 2>/dev/null || true)
  fi
  if [[ ! $width =~ ^[0-9]+$ ]] || (( width < 10 )); then
    width=80
  fi
  printf '%s' "$width"
}
render_bar() {
  # $1 label, $2 finished steps, $3 total steps, $4 current step name
  # Minimal Line style: a thin ━/─ line, no brackets. Download is
  # mint, Install is orange; the status text is grey while running
  # and green only once that stage is complete.
  local label=$1 done_steps=$2 total_steps=$3 current=$4
  local pct=$(( done_steps * 100 / total_steps ))
  local bar_width=28
  if (( UPDATE_TTY )); then
    # Fit label + bar + percent + counts + spinner + status into
    # width-1 columns so the line can never wrap. On a narrow
    # terminal the bar shrinks and the status is shortened; the
    # stage label, percentage and step count always stay.
    local counts="($done_steps/$total_steps)"
    local budget=$(( $(bar_term_width) - 1 ))
    # +2 for the left indent so the whole line still fits.
    local avail=$(( budget - 20 - ${#counts} ))
    if (( avail < 28 + ${#current} )); then
      bar_width=$(( avail * 2 / 5 ))
      if (( bar_width < 4 )); then bar_width=4; fi
      if (( bar_width > 28 )); then bar_width=28; fi
      if (( bar_width > avail )); then bar_width=$avail; fi
      if (( bar_width < 0 )); then bar_width=0; fi
      local room=$(( avail - bar_width ))
      if (( ${#current} > room )); then
        if (( room >= 2 )); then
          current="${current:0:$((room - 1))}…"
        elif (( room == 1 )); then
          current='…'
        else
          current=''
        fi
      fi
    fi
  fi
  local filled=$(( done_steps * bar_width / total_steps )) bar="" i
  local filled_bar="" empty_bar=""
  for ((i = 0; i < bar_width; i++)); do
    if (( i < filled )); then bar+='━'; filled_bar+='━';
    else bar+='─'; empty_bar+='─'; fi
  done
  if (( UPDATE_TTY )); then
    local colour='251;146;60' frame=${SPINNER_FRAMES:SPINNER_INDEX%4:1}
    local status_colour='170;175;185'
    if [[ $label == Download ]]; then colour='52;211;153'; fi
    if (( done_steps >= total_steps )); then
      frame='✔'; status_colour='74;222;128'
    fi
    # Blank line before the bar block, two-space left indent:
    # the bar must not stick to the window edges.
    if [[ ${UPDATE_BAR_ACTIVE:-0} != 1 ]]; then printf '\n' >&3; UPDATE_BAR_ACTIVE=1; fi
    printf '\r\033[K  \033[38;2;%sm%-8s\033[0m \033[38;2;%sm%s\033[38;2;55;60;72m%s\033[0m %3d%% (%d/%d) \033[38;2;%sm%s %s\033[0m' \
      "$colour" "$label" "$colour" "$filled_bar" "$empty_bar" \
      "$pct" "$done_steps" "$total_steps" "$status_colour" "$frame" "$current" >&3
  else
    printf '%s %s %d%% (%d/%d) %s\n' \
      "$label" "$bar" "$pct" "$done_steps" "$total_steps" "$current" >&3
  fi
  printf '%s %d%% (%d/%d) %s\n' "$label" "$pct" "$done_steps" "$total_steps" "$current"
}

next_bar_line() {
  # Move to the next bar (Download -> Install) inside the same
  # block: end this line only, no blank line between the bars.
  # The block keeps its blank line above and below.
  if (( UPDATE_TTY )) && [[ ${UPDATE_BAR_ACTIVE:-0} == 1 ]]; then
    printf '\n' >&3
  fi
  return 0
}

finish_bar_line() {
  # End the bar line plus one blank line after the block.
  if (( UPDATE_TTY )) && [[ ${UPDATE_BAR_ACTIVE:-0} == 1 ]]; then
    printf '\n\n' >&3; UPDATE_BAR_ACTIVE=0
  fi
  return 0
}

# Run one named step quietly: output lands in the capped log, the
# terminal bar animates gently while it runs (terminal only).
# Returns the command's exit status; callers fail via fail_update.
run_step() {
  local label=$1 done_steps=$2 total_steps=$3 current=$4
  shift 4
  render_bar "$label" "$done_steps" "$total_steps" "$current"
  if (( ! UPDATE_TTY )); then
    "$@"
    return $?
  fi
  "$@" &
  UPDATE_CHILD_PID=$!
  while kill -0 "$UPDATE_CHILD_PID" 2>/dev/null; do
    SPINNER_INDEX=$((SPINNER_INDEX + 1))
    render_bar "$label" "$done_steps" "$total_steps" "$current" >/dev/null
    sleep 0.2
  done
  local status=0
  wait "$UPDATE_CHILD_PID" || status=$?
  UPDATE_CHILD_PID=""
  return "$status"
}

close_update_log() {
  if [[ -n $UPDATE_LOG_PID ]]; then
    exec 1>&3 2>&4
    wait "$UPDATE_LOG_PID" 2>/dev/null || true
    UPDATE_LOG_PID=""
    python3 "$UPDATE_LOG_HELPER" prune "$UPDATE_LOG_DIR" || true
  fi
}

# Last meaningful log line, shown as the main error on failure.
last_log_error() {
  [[ -n $UPDATE_LOG && -r $UPDATE_LOG ]] || return 0
  local detail
  detail=$(grep -Ei 'fatal|error|failed|traceback|exception|denied|not found' \
    "$UPDATE_LOG" | grep -Ev '^Update failed:|^Restoring ' \
    | tail -n 1 || true)
  # Tail of a long error line, not its head: the cause is at the end.
  if (( ${#detail} > 300 )); then detail="...${detail: -297}"; fi
  printf '%s' "$detail"
}


# --- fast-update helpers ---
# Reusing the current venv is safe only when the dependency lock is
# unchanged and the venv provably matches it: same Python version and
# every pinned distribution installed at the pinned version. The stamp
# written by install/update proves which lock built the venv; installs
# from before the stamp existed fall back to comparing the lock before
# and after the download, plus the same distribution check (so a
# rolled-back venv whose versions differ is never reused).
deps_hash() { sha256sum "$1" | cut -d' ' -f1; }
python_version() {
  "$1" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")'
}
venv_matches_lock() {
  "$1" - "$2" <<'PYEOF'
import importlib.metadata
import operator
import platform
import re
import sys

OPS = {"<": operator.lt, "<=": operator.le, ">": operator.gt,
       ">=": operator.ge, "==": operator.eq, "!=": operator.ne}
ENV = {
    "python_version": ".".join(map(str, sys.version_info[:2])),
    "python_full_version": ".".join(map(str, sys.version_info[:3])),
    "sys_platform": sys.platform,
    "platform_python_implementation": platform.python_implementation(),
    "implementation_name": sys.implementation.name,
    "os_name": __import__("os").name,
    "platform_machine": platform.machine(),
    "extra": "",
}
TOKEN = re.compile(
    r"\s*(?:(?P<lp>\()|(?P<rp>\))|(?P<op><=|>=|==|!=|<|>)|"
    r"(?P<word>and|or|not|in)\b|"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)|"
    r"(?P<string>'[^']*'|\"[^\"]*\"))")


def marker_applies(marker):
    # Evaluate the marker forms uv emits in the full hashed lock.
    # Anything unrecognised fails closed (full rebuild), never reuse.
    tokens = []
    pos = 0
    while pos < len(marker):
        match = TOKEN.match(marker, pos)
        if not match:
            return None
        pos = match.end()
        kind = match.lastgroup
        value = match.group(kind)
        if kind == "string":
            value = value[1:-1]
        tokens.append((kind, value))
    index = 0

    def peek():
        return tokens[index] if index < len(tokens) else (None, None)

    def take(kind=None, value=None):
        nonlocal index
        got = peek()
        if (kind and got[0] != kind) or (value and got[1] != value):
            raise ValueError
        index += 1
        return got[1]

    def version(value):
        parts = value.split(".")
        if not all(part.isdigit() for part in parts):
            raise ValueError
        return tuple(int(part) for part in parts)

    def compare(left_name, op, right):
        if left_name not in ENV:
            raise ValueError
        left = ENV[left_name]
        if left_name in ("python_version", "python_full_version"):
            left_v, right_v = version(left), version(right)
            width = max(len(left_v), len(right_v))
            left_v += (0,) * (width - len(left_v))
            right_v += (0,) * (width - len(right_v))
            return OPS[op](left_v, right_v)
        if op not in ("==", "!="):
            raise ValueError
        return OPS[op](left, right)

    def primary():
        if peek() == ("word", "not"):
            take("word", "not")
            return not primary()
        if peek()[0] == "lp":
            take("lp")
            value = expression()
            take("rp")
            return value
        left = take("name")
        op = take("op")
        right = take("string")
        return compare(left, op, right)

    def conjunction():
        value = primary()
        while peek() == ("word", "and"):
            take("word", "and")
            value = primary() and value
        return value

    def expression():
        value = conjunction()
        while peek() == ("word", "or"):
            take("word", "or")
            value = conjunction() or value
        return value

    try:
        value = expression()
        if index != len(tokens):
            return None
        return value
    except (ValueError, IndexError):
        return None


# Join backslash continuations (the --hash lines) into one logical
# requirement, dropping comment lines.
logical = []
pending = ""
for raw in open(sys.argv[1], encoding="utf-8"):
    line = raw.strip()
    if not pending and (not line or line.startswith("#")):
        continue
    if line.endswith("\\"):
        pending += line[:-1].strip() + " "
        continue
    logical.append(pending + line)
    pending = ""
if pending:
    sys.exit(1)

for line in logical:
    match = re.fullmatch(
        r"([A-Za-z0-9_.-]+)(?:\[[^]]+])?==([^\s;\\]+)"
        r"(?:\s*;\s*(.+?))?(?:\s+--hash=sha256:[0-9a-f]{64})*",
        line)
    if not match:
        sys.exit(1)
    if match.group(3):
        applies = marker_applies(match.group(3).strip())
        if applies is None:
            sys.exit(1)
        if not applies:
            continue
    try:
        if importlib.metadata.version(match.group(1)) != match.group(2):
            sys.exit(1)
    except importlib.metadata.PackageNotFoundError:
        sys.exit(1)
PYEOF
}
can_reuse_venv() {
  local venv=$1 lock=$2 old_hash=$3 new_hash=$4 system_version=$5
  [[ -x $venv/bin/python && -r $lock ]] || return 1
  [[ $(python_version "$venv/bin/python" 2>/dev/null) == "$system_version" ]] || return 1
  venv_matches_lock "$venv/bin/python" "$lock" || return 1
  if [[ -r $venv/.moory-deps \
      && $(cat "$venv/.moory-deps") == "$new_hash $system_version" ]]; then
    return 0
  fi
  [[ -n $old_hash && $old_hash == "$new_hash" ]]
}
# A moved venv only has stale absolute paths in its console-script
# shebangs and activate scripts; rewriting those is instant and
# replaces the old second full pip install after the move.
relocate_venv() {
  python3 - "$1" "$2" <<'PYEOF'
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
}
# --- end fast-update helpers ---

# The auth identity/OAuth stores live in state/ and the unit grants it
# writable; create it before anything can restart the service, so an
# upgrade from a pre-auth install cannot die on a missing directory.
[[ -n $RECOVERY_MODE ]] || install -d -o moory -g moory -m 750 "$ROOT/state"
NEXT_VENV=""
PREVIOUS_VENV="$ROOT/.venv-previous"
VENV_SWAPPED=0
BACKUP=""
OLD_SOURCE_HEAD=$(git -C "$SOURCE" rev-parse --verify HEAD 2>/dev/null || true)
NEW_SOURCE_HEAD=""
# Complete rollback set: every path the update can create, replace or
# re-own. Absence is recorded too, so a file the failed update created
# (fetch units, test policy, venv stamp) is removed again instead of
# lingering beside the restored runtime.
MANAGED_PATHS=(
  "$ROOT/app"
  "$ROOT/venv/.moory-deps"
  "$ROOT/config/projects.json"
  /usr/local/bin/moory
  /usr/local/bin/moory-setup
  /usr/local/bin/moory-configure-caddy
  /usr/local/lib/moory
  /etc/systemd/system/moory.service
  /etc/systemd/system/moory-fetch.service
  /etc/systemd/system/moory-fetch.timer
  /etc/systemd/system/moory-test-broker.service
  /etc/systemd/system/moory-tests.slice
  /etc/systemd/system/moory-update-recovery.service
  /etc/systemd/system/moory-update-recovery-health.service
  /etc/moory/test-execution.json
  /etc/moory/test-resources.json
)
# --- Power-loss journal -------------------------------------------------
# The in-process rollback cannot run when power dies mid-update, and
# the next update used to back up the mixed half-new state as if it
# were the previous version (and orphan the old backup in /root).
# A tiny fsynced journal beside the maintenance lock records the
# backup location and phase before the first mutation. Recovery
# runs automatically at boot (the moory-update-recovery units
# moory.service pulls in, gated on this journal existing), and
# the next update run still recovers from it before taking any
# new backup if boot recovery could not finish.
UPDATE_JOURNAL=${MOORY_UPDATE_JOURNAL:-/var/lib/moory/update-journal/journal}
write_journal() {
  local phase=$1 journal_dir=${UPDATE_JOURNAL%/*} tmp
  [[ $journal_dir != "$UPDATE_JOURNAL" && ! -L $journal_dir ]] || return 1
  install -d -o root -g root -m 700 "$journal_dir" || return 1
  tmp=$(mktemp "$journal_dir/.journal.XXXXXX") || return 1
  {
    printf 'phase=%s\n' "$phase"
    printf 'backup=%s\n' "$BACKUP"
    printf 'root=%s\n' "$ROOT"
    printf 'old_head=%s\n' "$OLD_SOURCE_HEAD"
    printf 'new_head=%s\n' "$NEW_SOURCE_HEAD"
    printf 'venv_swapped=%s\n' "$VENV_SWAPPED"
  } > "$tmp" || { rm -f "$tmp"; return 1; }
  chmod 600 "$tmp"
  python3 - "$tmp" "$journal_dir" <<'PYEOF' || { rm -f "$tmp"; return 1; }
import os
import sys
fd = os.open(sys.argv[1], os.O_RDONLY)
os.fsync(fd)
os.close(fd)
PYEOF
  mv "$tmp" "$UPDATE_JOURNAL" || return 1
  python3 - "$journal_dir" <<'PYEOF'
import os
import sys
fd = os.open(sys.argv[1], os.O_RDONLY)
os.fsync(fd)
os.close(fd)
PYEOF
}
restore_managed_paths() {
  local backup=$1 ok=1 index path
  for index in "${!MANAGED_PATHS[@]}"; do
    path=${MANAGED_PATHS[$index]}
    rm -rf "$path" || ok=0
    if [[ ! -e $backup/$index.absent ]]; then
      mkdir -p "$(dirname "$path")" || ok=0
      cp -a "$backup/$index" "$path" || ok=0
    fi
  done
  (( ok == 1 ))
}
HEALTHCHECK=${MOORY_HEALTHCHECK:-/usr/local/lib/moory/healthcheck.sh}
poll_restored_healthy() {
  # Prove the restored runtime, not just that files were copied
  # back. Polls the local health gate; a failed unit has no
  # restart pending, so fail fast instead of waiting it out.
  local timeout=${MOORY_RECOVERY_HEALTH_TIMEOUT_SECONDS:-60}
  [[ $timeout =~ ^[0-9]+$ ]] || timeout=60
  local deadline=$((SECONDS + timeout))
  while (( SECONDS < deadline )); do
    if [[ -x $HEALTHCHECK ]] && "$HEALTHCHECK" --local >/dev/null 2>&1; then
      return 0
    fi
    if systemctl is-failed --quiet moory 2>/dev/null; then
      break
    fi
    sleep 1
  done
  return 1
}
prove_restored_healthy() {
  systemctl daemon-reload || return 1
  if systemctl is-enabled --quiet moory-test-broker 2>/dev/null; then
    systemctl restart moory-test-broker || return 1
  fi
  systemctl restart moory || return 1
  poll_restored_healthy
}
reset_source_if_downloaded() {
  # Put the source checkout back too, but only when it is exactly the
  # downloaded commit with a clean tree; never discard operator work.
  local old_head=$1 new_head=$2
  if [[ -n $old_head && -n $new_head && $old_head != "$new_head" \
      && $(git -C "$SOURCE" rev-parse --verify HEAD 2>/dev/null || true) == "$new_head" \
      && -z $(git -C "$SOURCE" status --porcelain 2>/dev/null) ]]; then
    git -C "$SOURCE" reset --hard "$old_head" >/dev/null
  fi
}
JOURNAL_PHASE="" JOURNAL_BACKUP="" JOURNAL_OLD_HEAD="" JOURNAL_NEW_HEAD=""
read_journal() {
  # Returns 0 with JOURNAL_* set, 1 when no journal exists (no
  # update was interrupted), 2 when a journal exists but cannot
  # be trusted (symlink, unknown phase, wrong root, missing or
  # symlinked backup): recovery must report that, never guess.
  JOURNAL_PHASE="" JOURNAL_BACKUP="" JOURNAL_OLD_HEAD="" JOURNAL_NEW_HEAD=""
  [[ -e $UPDATE_JOURNAL || -L $UPDATE_JOURNAL ]] || return 1
  local journal_root="" key value
  if [[ -f $UPDATE_JOURNAL && ! -L $UPDATE_JOURNAL ]]; then
    while IFS='=' read -r key value; do
      case "$key" in
        phase) JOURNAL_PHASE=$value ;;
        backup) JOURNAL_BACKUP=$value ;;
        root) journal_root=$value ;;
        old_head) JOURNAL_OLD_HEAD=$value ;;
        new_head) JOURNAL_NEW_HEAD=$value ;;
      esac
    done < "$UPDATE_JOURNAL"
  fi
  case "$JOURNAL_PHASE" in
    prepared|downloaded|venv-swapping|committed) ;;
    *) return 2 ;;
  esac
  if [[ $journal_root != "$ROOT" \
      || ! $JOURNAL_BACKUP =~ ^/root/moory-update-backup\.[A-Za-z0-9]+$ \
      || ! -d $JOURNAL_BACKUP || -L $JOURNAL_BACKUP ]]; then
    return 2
  fi
  return 0
}
invalid_journal_message() {
  echo "Interrupted-update journal is invalid ($UPDATE_JOURNAL); not touching the installed files. Inspect it and $JOURNAL_BACKUP, then remove the journal to proceed." >&2
}
restore_previous_version() {
  local ok=1 orphan
  restore_managed_paths "$JOURNAL_BACKUP" || ok=0
  if [[ -d $PREVIOUS_VENV ]]; then
    rm -rf "$ROOT/venv" || ok=0
    mv "$PREVIOUS_VENV" "$ROOT/venv" || ok=0
  elif [[ ! -d $ROOT/venv ]]; then
    ok=0
  fi
  for orphan in "$ROOT"/.venv-next.*; do
    [[ -e $orphan && ! -L $orphan ]] && rm -rf "$orphan"
  done
  reset_source_if_downloaded "$JOURNAL_OLD_HEAD" "$JOURNAL_NEW_HEAD" || ok=0
  (( ok == 1 ))
}
recover_interrupted_update() {
  # Update-run recovery: restore, restart, prove healthy, and
  # only then drop the journal and backup.
  local rc=0
  read_journal || rc=$?
  (( rc == 1 )) && return 0
  if (( rc != 0 )); then
    invalid_journal_message
    exit 1
  fi
  if [[ $JOURNAL_PHASE == committed ]]; then
    # The new version already proved healthy; only cleanup was lost.
    rm -f "$UPDATE_JOURNAL"; rm -rf "$JOURNAL_BACKUP"
    return 0
  fi
  say "Recovering from an interrupted update; restoring the previous version first..."
  if restore_previous_version && prove_restored_healthy; then
    rm -f "$UPDATE_JOURNAL"; rm -rf "$JOURNAL_BACKUP"
    say "Previous version restored and healthy; continuing with the update."
    return 0
  fi
  echo "Recovery from the interrupted update could not prove the previous version healthy. Journal and backup kept ($UPDATE_JOURNAL, $JOURNAL_BACKUP); fix the service, then run the update again to retry recovery." >&2
  exit 1
}
recover_at_boot() {
  # Boot recovery, first half (moory-update-recovery.service,
  # ordered Before=moory.service): restore the previous version
  # before Moory starts, so the mixed half-updated runtime never
  # serves. Moory is deliberately not restarted here -- its start
  # job is queued behind this unit, so a blocking restart would
  # deadlock; it starts on the restored version right after, and
  # recover_health proves it before the journal is dropped. The
  # journal and backup stay until that proof, so a second power
  # loss in between simply restores again (idempotent).
  local rc=0
  read_journal || rc=$?
  (( rc == 1 )) && return 0
  if (( rc != 0 )); then
    invalid_journal_message
    echo "Boot recovery did not run; inspect: journalctl -u moory-update-recovery -u moory --no-pager" >&2
    return 1
  fi
  if [[ $JOURNAL_PHASE == committed ]]; then
    # The new version already proved healthy; only cleanup was
    # lost. Never disturb the healthy service for that.
    rm -f "$UPDATE_JOURNAL"; rm -rf "$JOURNAL_BACKUP"
    say "Interrupted update had already committed; cleaned up its journal and backup."
    return 0
  fi
  say "Recovering from an interrupted update before Moory starts; restoring the previous version..."
  if ! restore_previous_version; then
    echo "Boot recovery could not restore the previous version. Journal and backup kept ($UPDATE_JOURNAL, $JOURNAL_BACKUP); inspect: journalctl -u moory-update-recovery -u moory --no-pager" >&2
    return 1
  fi
  # The restored unit files must be what systemd loads next.
  if ! systemctl daemon-reload; then
    echo "Boot recovery restored the previous version but daemon-reload failed. Journal and backup kept ($UPDATE_JOURNAL, $JOURNAL_BACKUP); inspect: journalctl -u moory-update-recovery -u moory --no-pager" >&2
    return 1
  fi
  say "Previous version restored; Moory will start on it and its health will be proven next."
  return 0
}
recover_health() {
  # Boot recovery, second half (moory-update-recovery-health.
  # service, ordered After=moory.service): systemd has started
  # Moory on the restored version; prove it healthy and only
  # then drop the journal and backup. Failure keeps both, fails
  # this unit loudly, and the next boot or update retries.
  local rc=0
  read_journal || rc=$?
  (( rc == 1 )) && return 0
  if (( rc != 0 )); then
    invalid_journal_message
    echo "Boot recovery health proof did not run; inspect: journalctl -u moory-update-recovery-health -u moory --no-pager" >&2
    return 1
  fi
  if [[ $JOURNAL_PHASE == committed ]]; then
    rm -f "$UPDATE_JOURNAL"; rm -rf "$JOURNAL_BACKUP"
    return 0
  fi
  if poll_restored_healthy; then
    rm -f "$UPDATE_JOURNAL"; rm -rf "$JOURNAL_BACKUP"
    say "Previous version restored and healthy; interrupted-update journal cleared."
    return 0
  fi
  echo "Boot recovery could not prove the previous version healthy. Journal and backup kept ($UPDATE_JOURNAL, $JOURNAL_BACKUP) so the next boot or update retries; inspect: journalctl -u moory -u moory-update-recovery-health --no-pager" >&2
  return 1
}
cleanup_orphan_backups() {
  # Backups no journal points at (crash during backup, or the old
  # updater's leftovers) must not pile up in /root forever.  The
  # maintenance lock is held, so no live update owns them.
  local orphan
  for orphan in /root/moory-update-backup.*; do
    if [[ -d $orphan && ! -L $orphan ]]; then
      rm -rf "$orphan"
    fi
  done
  for orphan in "$ROOT"/.venv-next.*; do
    if [[ -e $orphan && ! -L $orphan ]]; then
      rm -rf "$orphan"
    fi
  done
}
if [[ -n $RECOVERY_MODE ]]; then
  trap - ERR INT TERM
  if [[ $RECOVERY_MODE == boot ]]; then
    recover_at_boot
  else
    recover_health
  fi
  exit $?
fi
recover_interrupted_update
cleanup_orphan_backups
# Power loss between the two venv moves leaves $ROOT/venv missing
# and .venv-previous the only healthy environment; restore it
# instead of deleting it as stale.
if [[ ! -d $ROOT/venv && -d $PREVIOUS_VENV ]]; then
  mv "$PREVIOUS_VENV" "$ROOT/venv"
fi
rm -rf "$PREVIOUS_VENV"
BACKUP=$(mktemp -d /root/moory-update-backup.XXXXXX)
for index in "${!MANAGED_PATHS[@]}"; do
  path=${MANAGED_PATHS[$index]}
  if [[ -e $path || -L $path ]]; then
    cp -a "$path" "$BACKUP/$index"
  else
    : > "$BACKUP/$index.absent"
  fi
done
# Journal before the first mutation (download included): from here
# on, a power loss is recovered automatically at boot, or by the
# next update run if boot recovery could not finish.
write_journal prepared \
  || { echo "Could not write the update journal; no changes made." >&2; exit 1; }
rollback() {
  local ok=1
  [[ -z $NEXT_VENV ]] || rm -rf "$NEXT_VENV" || ok=0
  restore_managed_paths "$BACKUP" || ok=0
  if (( VENV_SWAPPED )); then
    if [[ -d $PREVIOUS_VENV ]]; then
      rm -rf "$ROOT/venv" || ok=0
      mv "$PREVIOUS_VENV" "$ROOT/venv" || ok=0
    else
      ok=0
    fi
  fi
  reset_source_if_downloaded "$OLD_SOURCE_HEAD" "$NEW_SOURCE_HEAD" || ok=0
  prove_restored_healthy || ok=0
  (( ok == 1 ))
}
fail_update() {
  local message=$1 status=${2:-1}
  trap - ERR INT TERM
  finish_bar_line
  printf '✘ %s\n' "$message" >&3
  printf 'Update failed: %s\n' "$message"
  say "Restoring the previous version..."
  if rollback; then
    rm -f "$UPDATE_JOURNAL"; rm -rf "$BACKUP"
    say "Previous version restored and healthy."
  else
    # Keep journal + backup: the next update retries recovery
    # instead of backing up this mixed state as the previous one.
    printf '✘ Rollback finished but the previous version is not proven healthy. Inspect: journalctl -u moory -n 50 --no-pager\n' >&3
    printf '%s\n' "Rollback finished but the previous version is not proven healthy."
  fi
  close_update_log
  local detail=""
  detail=$(last_log_error)
  if [[ -n $detail && $detail != *"$message"* ]]; then
    printf 'Main error: %s\n' "$detail" >&4
  fi
  if [[ -n $UPDATE_LOG ]]; then
    printf 'Full update log: %s\n' "$UPDATE_LOG" >&4
  fi
  exit "$status"
}
on_update_error() {
  local status=$?
  fail_update "Update step failed (exit $status); previous version restored." "$status"
}
on_update_interrupt() {
  if [[ -n $UPDATE_CHILD_PID ]]; then
    kill "$UPDATE_CHILD_PID" 2>/dev/null || true
  fi
  fail_update "Update interrupted; previous version restored." 130
}
trap on_update_error ERR
trap on_update_interrupt INT TERM
OLD_LOCK_HASH=""
if [[ -r $SOURCE/requirements.lock ]]; then
  OLD_LOCK_HASH=$(deps_hash "$SOURCE/requirements.lock")
fi
run_step Download 0 "$DOWNLOAD_TOTAL" "fetching latest Moory" \
  git -C "$SOURCE" fetch --prune origin \
  || fail_update "Download failed while fetching the latest Moory." $?
run_step Download 1 "$DOWNLOAD_TOTAL" "applying download" \
  git -C "$SOURCE" merge --ff-only origin/main \
  || fail_update "Download failed while applying the latest Moory." $?
NEW_SOURCE_HEAD=$(git -C "$SOURCE" rev-parse --verify HEAD)
write_journal downloaded || fail_update "Could not update the update journal." 1
render_bar Download "$DOWNLOAD_TOTAL" "$DOWNLOAD_TOTAL" "download complete"
next_bar_line
# Fast path: dependencies unchanged, keep the current venv and copy
# only the new code. Otherwise the full path below rebuilds the venv.
NEW_LOCK_HASH=$(deps_hash "$SOURCE/requirements.lock")
SYSTEM_PYTHON_VERSION=$(python_version python3)
FAST_UPDATE=0
if can_reuse_venv "$ROOT/venv" "$SOURCE/requirements.lock" \
    "$OLD_LOCK_HASH" "$NEW_LOCK_HASH" "$SYSTEM_PYTHON_VERSION"; then
  FAST_UPDATE=1
  INSTALL_TOTAL=5
  STEP_CHECK=0; STEP_FILES=1; STEP_RESTART=2; STEP_HEALTH=3; STEP_FINISH=4
  # Log only (stdout): a white line between the two bars looks broken
  # on the terminal, and the bars already show the fast path (5 steps).
  printf '%s\n' "Dependencies unchanged; reusing the current environment."
else
  INSTALL_TOTAL=8
  STEP_CHECK=2; STEP_FILES=4; STEP_RESTART=5; STEP_HEALTH=6; STEP_FINISH=7
fi
if (( FAST_UPDATE )); then
  run_step Install "$STEP_CHECK" "$INSTALL_TOTAL" "checking new code" \
    "$ROOT/venv/bin/python" -m py_compile "$SOURCE"/src/moory/*.py \
    || fail_update "Install failed: the new code does not compile." $?
  printf '%s %s\n' "$NEW_LOCK_HASH" "$SYSTEM_PYTHON_VERSION" \
    > "$ROOT/venv/.moory-deps"
else
  NEXT_VENV=$(mktemp -d "$ROOT/.venv-next.XXXXXX")
  run_step Install 0 "$INSTALL_TOTAL" "preparing environment" \
    python3 -m venv "$NEXT_VENV" \
    || fail_update "Install failed while preparing the environment." $?
  chmod 755 "$NEXT_VENV"
  run_step Install 1 "$INSTALL_TOTAL" "installing dependencies" \
    "$NEXT_VENV/bin/pip" install --require-hashes -r "$SOURCE/requirements.lock" \
    || fail_update "Install failed while installing dependencies." $?
  # a+rX: the sandbox DynamicUser must read pyvenv.cfg and
  # site-packages (strict root umask leaves them 640/750).  An
  # existing reused venv is repaired by the broker preflight.
  chmod -R a+rX "$NEXT_VENV"
  printf '%s %s\n' "$NEW_LOCK_HASH" "$SYSTEM_PYTHON_VERSION" \
    > "$NEXT_VENV/.moory-deps"
  run_step Install "$STEP_CHECK" "$INSTALL_TOTAL" "checking new code" \
    "$NEXT_VENV/bin/python" -m py_compile "$SOURCE"/src/moory/*.py \
    || fail_update "Install failed: the new code does not compile." $?
  # Flag before the first mv: an interrupt between the two moves
  # must still roll the old venv back instead of orphaning it.
  VENV_SWAPPED=1
  write_journal venv-swapping || fail_update "Could not update the update journal." 1
  mv "$ROOT/venv" "$PREVIOUS_VENV"
  mv "$NEXT_VENV" "$ROOT/venv"
  # Console scripts keep the staging path in their shebangs; rewrite
  # those paths and prove pip runs from the final location instead of
  # reinstalling every package a second time.
  run_step Install 3 "$INSTALL_TOTAL" "finalising environment" \
    relocate_venv "$NEXT_VENV" "$ROOT/venv" \
    || fail_update "Install failed while finalising the environment." $?
  "$ROOT/venv/bin/pip" --version >/dev/null \
    || fail_update "Install failed while finalising the environment." $?
  "$ROOT/venv/bin/pip" check >/dev/null \
    || fail_update "Install failed: installed dependencies are inconsistent." $?
fi
# System dependency guarantee: installs from before `age` joined the
# installer never got it and updates never added it, which broke
# transfer at /hello. Install only when missing, so a normal fast
# update stays fast; apt output lands in the capped update log.
ensure_age_dependency() {
  if command -v age >/dev/null 2>&1 && command -v age-keygen >/dev/null 2>&1; then
    return 0
  fi
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  NEEDRESTART_MODE=l apt-get install --no-upgrade -y age
  command -v age >/dev/null 2>&1 && command -v age-keygen >/dev/null 2>&1
}
run_step Install "$STEP_FILES" "$INSTALL_TOTAL" "installing Moory files" \
  ensure_age_dependency \
  || fail_update "Install failed: the age package could not be installed." $?
# Self-repair repository ownership: transfers before the ownership
# fix cloned projects as root, leaving $ROOT/repos root-owned so Git
# refused to work as moory. An update repairs every entry that is not
# already moory:moory (symlinks themselves, never their targets), so
# the operator never has to chown by hand. Failure is loud and rolls
# back like any other install step.
repair_repo_ownership() {
  install -d -o moory -g moory -m 750 "$ROOT/repos" || return 1
# Traversal-only root so the sandbox can execute the real
# $ROOT/venv/bin/python (see install.sh); subdirs stay 750/700.
install -d -o moory -g moory -m 711 "$ROOT" || return 1
  find "$ROOT/repos" \( ! -user moory -o ! -group moory \) \
    -exec chown -h moory:moory {} +
}
repair_repo_ownership \
  || fail_update "Install failed: repository ownership could not be repaired." $?
# Generic app-module copy (phase 2b): ship every src/moory/*.py and
# drop stale modules, so the updater can never leave a module behind.
for stale in "$ROOT"/app/*.py; do
  [[ -e $stale ]] || continue
  [[ -f $SOURCE/src/moory/$(basename "$stale") ]] || rm -f "$stale"
done
for module in "$SOURCE"/src/moory/*.py; do
  name=$(basename "$module")
  [[ $name =~ ^(__init__|[a-z][a-z0-9_]*)\.py$ && ! -L $module ]] || fail_update "Install failed: unsafe app module $name."
  install -o moory -g moory -m 640 "$module" "$ROOT/app/$name"
done
# Prove every installed module is byte-identical to the downloaded
# source and drop stale bytecode, so the restarted service can never
# run a mix of new server.py with an old sibling module (the /connect
# 404: new server, pre-connect oauth.py, health still green).
for module in "$SOURCE"/src/moory/*.py; do
  cmp -s "$module" "$ROOT/app/$(basename "$module")" \
    || fail_update "Install failed: installed module $(basename "$module") does not match the downloaded source."
done
rm -rf "$ROOT/app/__pycache__"
install -d -o moory -g moory -m 750 "$ROOT/state"
install -o root -g root -m 755 "$SOURCE/scripts/moory" /usr/local/bin/moory
install -o root -g root -m 755 "$SOURCE/scripts/moory-setup" /usr/local/bin/moory-setup
install -o root -g root -m 755 "$SOURCE/scripts/configure-caddy.sh" /usr/local/bin/moory-configure-caddy
install -o root -g root -m 755 "$SOURCE/scripts/ensure-caddy.sh" /usr/local/lib/moory/ensure-caddy.sh
install -o root -g root -m 755 "$SOURCE/scripts/update.sh" /usr/local/lib/moory/update.sh
install -o root -g root -m 755 "$SOURCE/scripts/update-log.py" /usr/local/lib/moory/update-log.py
install -o root -g root -m 755 "$SOURCE/scripts/import-quick-repos.py" /usr/local/lib/moory/import-quick-repos.py
install -o root -g root -m 755 "$SOURCE/scripts/uninstall.sh" /usr/local/lib/moory/uninstall.sh
install -o root -g root -m 755 "$SOURCE/scripts/healthcheck.sh" /usr/local/lib/moory/healthcheck.sh
install -o root -g root -m 755 "$SOURCE/scripts/lab-health.sh" /usr/local/lib/moory/lab-health.sh
install -o root -g root -m 755 "$SOURCE/scripts/migrate-caddy-auth.sh" /usr/local/lib/moory/migrate-caddy-auth.sh
install -o root -g root -m 755 "$SOURCE/scripts/fetch.sh" /usr/local/lib/moory/fetch.sh
install -o root -g root -m 755 "$SOURCE/scripts/restore.sh" /usr/local/lib/moory/restore.sh
install -o root -g root -m 755 "$SOURCE/scripts/transfer.py" /usr/local/lib/moory/transfer.py
install -o root -g root -m 755 "$SOURCE/src/moory/test_broker.py" /usr/local/lib/moory/test-broker.py
install -o root -g root -m 644 "$SOURCE/src/moory/test_profiles.py" /usr/local/lib/moory/test_profiles.py
install -o root -g root -m 644 "$SOURCE/src/moory/test_activation.py" /usr/local/lib/moory/test_activation.py
if [[ ! -f /etc/moory/test-execution.json ]]; then
  printf '{\n  "enabled": false,\n  "root": "%s"\n}\n' "$ROOT" > /etc/moory/test-execution.json
fi
# Repair operator-file ownership on every update, not only when the
# file is newly created: a root rewrite once left projects.json
# root:root 640 and the updated service would crash-loop on it.
install -d -o root -g moory -m 750 "$ROOT/config"
for operator_file in "$ROOT/config/projects.json" \
    /etc/moory/test-execution.json /etc/moory/test-resources.json; do
  if [[ -f $operator_file && ! -L $operator_file ]]; then
    chown root:moory "$operator_file"; chmod 640 "$operator_file"
  fi
done
sed "s|@MOORY_ROOT@|$ROOT|g" "$SOURCE/systemd/moory.service" > /etc/systemd/system/moory.service
chmod 644 /etc/systemd/system/moory.service
install -o root -g root -m 644 "$SOURCE/systemd/moory-fetch.service" /etc/systemd/system/moory-fetch.service
install -o root -g root -m 644 "$SOURCE/systemd/moory-fetch.timer" /etc/systemd/system/moory-fetch.timer
install -o root -g root -m 644 "$SOURCE/systemd/moory-test-broker.service" /etc/systemd/system/moory-test-broker.service
install -o root -g root -m 644 "$SOURCE/systemd/moory-tests.slice" /etc/systemd/system/moory-tests.slice
# Boot-recovery units are never enabled: moory.service pulls them
# in with Wants= on every start and their ConditionPathExists on
# the update journal keeps them no-ops on a healthy install.
install -o root -g root -m 644 "$SOURCE/systemd/moory-update-recovery.service" /etc/systemd/system/moory-update-recovery.service
install -o root -g root -m 644 "$SOURCE/systemd/moory-update-recovery-health.service" /etc/systemd/system/moory-update-recovery-health.service
# Re-apply the operator's test-resource allocation to the slice caps
# (the allocation file itself is never overwritten here).
if [[ -f /etc/moory/test-resources.json ]]; then
  python3 /usr/local/lib/moory/test_activation.py apply-resources >/dev/null \
    || warn_terminal "Warning: stored test-resource allocation could not be applied to the slice"
fi
"$ROOT/venv/bin/python" -m py_compile "$ROOT"/app/*.py
# The broker unit is installed but never enabled by an update; if the
# operator had enabled it, restart it on the new code, else leave it
# off.  daemon-reload first, so a changed unit is what restarts.
systemctl daemon-reload
if systemctl is-enabled --quiet moory-test-broker 2>/dev/null; then
  systemctl restart moory-test-broker
fi
render_bar Install "$STEP_RESTART" "$INSTALL_TOTAL" "restarting Moory"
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
# One healthcheck run per attempt: --public already includes every
# local check, so running local first and then public repeated the
# whole gate (systemctl, py_compile, curls) twice on the success
# path. Poll every second under a 60s deadline instead of 10 tries
# with fixed 3s sleeps (the old loop also slept after the last try):
# the service usually needs a few seconds to start, and a 1s poll
# notices success as soon as every criterion really passes, while
# the deadline keeps the total wait at least as generous as before.
# A unit in the failed state has no restart pending (auto-restart
# shows as activating), so fail fast into rollback instead of
# waiting out the deadline.
HEALTHY=0
attempt=0
health_deadline=$((SECONDS + 60))
while (( SECONDS < health_deadline )); do
  attempt=$((attempt + 1))
  SPINNER_INDEX=$((SPINNER_INDEX + 1))
  if (( UPDATE_TTY || attempt == 1 )); then
    render_bar Install "$STEP_HEALTH" "$INSTALL_TOTAL" "health check (attempt $attempt)"
  fi
  if { [[ $PUBLIC_HEALTH -eq 0 ]] && /usr/local/lib/moory/healthcheck.sh; } \
      || { [[ $PUBLIC_HEALTH -eq 1 ]] && /usr/local/lib/moory/healthcheck.sh --public; }; then
    HEALTHY=1
    break
  fi
  if systemctl is-failed --quiet moory 2>/dev/null; then
    break
  fi
  sleep 1
done
if (( HEALTHY != 1 )); then
  fail_update "Updated runtime failed end-to-end health checks; restoring the previous runtime" 1
fi
render_bar Install "$STEP_FINISH" "$INSTALL_TOTAL" "finishing up"
# The new version proved healthy: mark committed before cleanup, so
# a power loss here is recognised as finished, not rolled back.
write_journal committed || true
if (( VENV_SWAPPED )); then rm -rf "$PREVIOUS_VENV"; fi
VENV_SWAPPED=0
rm -f "$UPDATE_JOURNAL"; rm -rf "$BACKUP"; trap - ERR INT TERM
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
record_source_version || warn_terminal "WARNING: Moory updated, but recording the source version in the install manifest failed."
if [[ -f /etc/systemd/system/moory-lab-mcp.service ]]; then
  if ! "$SOURCE/scripts/update-lab.sh"; then
    warn_terminal "WARNING: Moory updated, but the lab sidecar is NOT healthy (update/health check failed; rollback may have been attempted). Inspect: journalctl -u moory-lab-mcp -u moory-lab-gateway -n 50 --no-pager"
  fi
fi
render_bar Install "$INSTALL_TOTAL" "$INSTALL_TOTAL" "install complete"
finish_bar_line
trap - ERR INT TERM
close_update_log
if (( UPDATE_TTY )); then
  printf '\033[38;2;74;222;128m✔ Moory updated successfully.\033[0m\n'
else
  printf '✔ Moory updated successfully.\n'
fi
if [[ -n $UPDATE_LOG ]]; then
  printf 'Full update log: %s\n' "$UPDATE_LOG"
fi
