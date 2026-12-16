#!/usr/bin/env bash
set -Eeuo pipefail
REPO_URL=https://github.com/dalmaktube-creator/DV-Moory.git
INSTALL_DIR=/opt/moory
[[ ${EUID} -eq 0 ]] || { echo "Run this installer with sudo." >&2; exit 1; }
[[ -r /etc/os-release ]] || { echo "Operating system version could not be detected." >&2; exit 1; }
. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
  ubuntu:22.04|ubuntu:24.04|debian:12|debian:13) ;;
  *) echo "Moory supports Ubuntu 22.04, Ubuntu 24.04, Debian 12 and Debian 13; this server is ${PRETTY_NAME:-unknown}." >&2; exit 1 ;;
esac

die() { echo "$*" >&2; exit 1; }
# --- Quiet progress output (same Minimal Line style as update) -------
# Full apt/git/pip output goes to a size-capped log file (1 MiB per
# file, newest 5 kept, 5 MiB total); the terminal shows only honest
# Download/Install step bars. Download is mint, Install is orange,
# and green means that stage is complete. Non-terminal output gets
# plain lines, no colour and no animation.
MQ_LOG=${MOORY_INSTALL_LOG:-}
MQ_TTY=0
[[ -t 1 && -z ${NO_COLOR:-} ]] && MQ_TTY=1
MQ_SPINNER='|/-\'
MQ_SPIN=0
mq_init_log() {
  if [[ -z $MQ_LOG ]]; then
    local dir=${MOORY_LOG_DIR:-/var/log/moory}
    install -d -o root -g root -m 700 "$dir" 2>/dev/null \
      || dir=$(mktemp -d)
    MQ_LOG="$dir/$1-$(date -u +%Y%m%dT%H%M%SZ)-$$.log"
    if ! { : >>"$MQ_LOG"; } 2>/dev/null; then
      # Log dir exists but is not writable by us (e.g. root-owned 700
      # while a test runs unprivileged): fall back instead of dying.
      dir=$(mktemp -d)
      MQ_LOG="$dir/$1-$(date -u +%Y%m%dT%H%M%SZ)-$$.log"
      : >>"$MQ_LOG"
    fi
    chmod 600 "$MQ_LOG"
    local n=0 total=0 f size
    while IFS= read -r f; do
      [[ -n $f ]] || continue
      n=$((n + 1)); size=$(stat -c %s "$f" 2>/dev/null || echo 0)
      total=$((total + size))
      if (( n > 5 || total > 5242880 )); then rm -f "$f"; fi
    done < <(ls -t "$dir"/install-*.log "$dir"/transfer-*.log 2>/dev/null)
  fi
  export MOORY_INSTALL_LOG="$MQ_LOG"
}
mq_trim_log() {
  [[ -n $MQ_LOG && -f $MQ_LOG ]] || return 0
  local size
  size=$(stat -c %s "$MQ_LOG" 2>/dev/null || echo 0)
  if (( size > 1048576 )); then
    tail -c 900000 "$MQ_LOG" >"$MQ_LOG.tmp" \
      && printf '\n[log truncated at size cap]\n' >>"$MQ_LOG.tmp" \
      && mv "$MQ_LOG.tmp" "$MQ_LOG" && chmod 600 "$MQ_LOG"
  fi
}
mq_term_width() {
  # Real terminal width: COLUMNS if exported, else ask the tty
  # itself (stty/tput). A phone terminal (Termius) is only about
  # 40-50 columns; the old fixed 28-char bar made the whole line
  # wrap, so every animation frame landed on a fresh line instead
  # of rewriting the same line.
  local width=${COLUMNS:-}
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
mq_bar() {
  local label=$1 done_steps=$2 total_steps=$3 current=$4
  local pct=$(( done_steps * 100 / total_steps ))
  local bar_width=28
  if (( MQ_TTY )); then
    # Fit label + bar + percent + counts + spinner + status into
    # width-1 columns so the line can never wrap. On a narrow
    # terminal the bar shrinks and the status is shortened; the
    # stage label, percentage and step count always stay.
    local counts="($done_steps/$total_steps)"
    local budget=$(( $(mq_term_width) - 1 ))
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
  if (( MQ_TTY )); then
    local colour='251;146;60' frame=${MQ_SPINNER:MQ_SPIN%4:1}
    local status_colour='170;175;185'
    if [[ $label == Download ]]; then colour='52;211;153'; fi
    if (( done_steps >= total_steps )); then
      frame='✔'; status_colour='74;222;128'
    fi
    # Blank line before the bar block, two-space left indent:
    # the bar must not stick to the window edges.
    if [[ ${MQ_BAR_ACTIVE:-0} != 1 ]]; then printf '\n'; MQ_BAR_ACTIVE=1; fi
    printf '\r\033[K  \033[38;2;%sm%-8s\033[0m \033[38;2;%sm%s\033[38;2;55;60;72m%s\033[0m %3d%% (%d/%d) \033[38;2;%sm%s %s\033[0m' \
      "$colour" "$label" "$colour" "$filled_bar" "$empty_bar" \
      "$pct" "$done_steps" "$total_steps" "$status_colour" \
      "$frame" "$current"
  else
    printf '%s %s %d%% (%d/%d) %s\n' \
      "$label" "$bar" "$pct" "$done_steps" "$total_steps" "$current"
  fi
}
mq_next_line() {
  # Move to the next bar (Download -> Install) inside the same
  # block: end this line only, no blank line between the bars.
  # The block keeps its blank line above and below.
  if (( MQ_TTY )) && [[ ${MQ_BAR_ACTIVE:-0} == 1 ]]; then
    printf '\n'
  fi
  return 0
}
mq_finish_line() {
  # End the bar line plus one blank line after the block.
  if (( MQ_TTY )) && [[ ${MQ_BAR_ACTIVE:-0} == 1 ]]; then
    printf '\n\n'; MQ_BAR_ACTIVE=0
  fi
  return 0
}
mq_fail() {
  mq_finish_line
  printf '✘ %s failed.\n' "$1" >&2
  if [[ -n $MQ_LOG && -r $MQ_LOG ]]; then
    local detail
    detail=$(grep -Ei 'fatal|error|failed|traceback|exception|denied|not found' \
      "$MQ_LOG" | tail -n 1 || true)
    # Show the END of a long error line: the cause sits at the tail,
    # cutting from the start hid it.
    if (( ${#detail} > 300 )); then detail="...${detail: -297}"; fi
    [[ -z $detail ]] || printf '%s\n' "$detail" >&2
    printf 'Full log: %s\n' "$MQ_LOG" >&2
  fi
}
# Run one named step quietly: output lands in the capped log, the
# terminal bar animates gently while it runs (terminal only).
mq_run() {
  local label=$1 done_steps=$2 total_steps=$3 current=$4
  shift 4
  mq_bar "$label" "$done_steps" "$total_steps" "$current"
  printf '== %s: %s ==\n' "$label" "$current" >>"$MQ_LOG"
  local status=0
  if (( ! MQ_TTY )); then
    "$@" >>"$MQ_LOG" 2>&1 || status=$?
  else
    "$@" >>"$MQ_LOG" 2>&1 &
    local pid=$!
    while kill -0 "$pid" 2>/dev/null; do
      MQ_SPIN=$((MQ_SPIN + 1))
      mq_bar "$label" "$done_steps" "$total_steps" "$current"
      sleep 0.2
    done
    wait "$pid" || status=$?
  fi
  mq_trim_log
  if (( status != 0 )); then mq_fail "$current"; fi
  return "$status"
}
# --- end quiet progress output ---------------------------------------

# Optional pin + unattended passthrough. Without flags this bootstrap
# behaves exactly as before: main, interactive. With --ref it installs
# that exact branch, tag or commit (a transfer pins the new server to
# the source server's commit); the resolved commit is recorded by the
# installer in the install manifest. --unattended/--config are forwarded
# to scripts/install.sh; only the answer-file path travels in argv,
# never a secret value.
REF=${MOORY_INSTALL_REF:-}
UNATTENDED=0
ANSWER_FILE=${MOORY_INSTALL_CONFIG_FILE:-}
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ref)
      [[ $# -ge 2 ]] || die "--ref requires a branch, tag or commit"
      REF=$2; shift 2 ;;
    --ref=*) REF=${1#--ref=}; shift ;;
    --unattended) UNATTENDED=1; shift ;;
    --config)
      [[ $# -ge 2 ]] || die "--config requires a file path"
      ANSWER_FILE=$2; UNATTENDED=1; shift 2 ;;
    --config=*) ANSWER_FILE=${1#--config=}; UNATTENDED=1; shift ;;
    -h|--help)
      cat <<'EOF'
Usage: install.sh [--ref BRANCH|TAG|COMMIT] [--unattended [--config FILE]]

Without flags: installs main interactively. --ref pins the exact source
version. --unattended never prompts; settings come from the answer file
or environment (see scripts/install.sh --help).
EOF
      exit 0 ;;
    *) die "Unknown installer argument: $1" ;;
  esac
done
case "${MOORY_UNATTENDED:-}" in
  1|true) UNATTENDED=1 ;;
  ''|0|false) ;;
  *) die "MOORY_UNATTENDED must be 0, 1, true or false" ;;
esac
[[ -z $ANSWER_FILE ]] || UNATTENDED=1
if [[ -n $REF ]]; then
  [[ $REF =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && $REF != *..* && $REF != *//* && $REF != */ ]] \
    || die "Invalid --ref value"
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
    echo "Another Moory install or update is already running." >&2
    exit 1; }
  export MOORY_MAINTENANCE_LOCK_HELD=1
}
acquire_maintenance_lock

# Reinstalling over a live service is refused, deliberately: the
# installer rebuilt the venv in place under the running process (a
# pip failure corrupted the live environment) and replaced app files
# without a restart, so the health gate proved the OLD code while
# claiming the new install.  Update is the safe path for an active
# install (staged venv, restart, health gate, rollback); a genuine
# reinstall starts by stopping the service, which also makes the
# operator's intent explicit.  Fresh and transfer installs have no
# active unit and are unaffected.
refuse_active_reinstall() {
  [[ -r /etc/moory/install.env \
      && -f /etc/systemd/system/moory.service ]] || return 0
  command -v systemctl >/dev/null 2>&1 || return 0
  if systemctl is-active --quiet moory.service 2>/dev/null; then
    echo "Moory is already installed and running; refusing to reinstall over the live service." >&2
    echo "To upgrade, run: sudo moory update   (menu option 5)" >&2
    echo "To reinstall from scratch, stop it first: sudo systemctl stop moory.service" >&2
    exit 1
  fi
}
refuse_active_reinstall

export DEBIAN_FRONTEND=noninteractive
mq_init_log install
download_packages() {
  apt-get update && apt-get install -y git ca-certificates age
  command -v age >/dev/null 2>&1 && command -v age-keygen >/dev/null 2>&1
}
mq_run Download 0 2 "installing system packages" download_packages
fetch_source() {
if [[ -d "$INSTALL_DIR/.git" ]]; then
  [[ $(stat -c '%u' "$INSTALL_DIR") -eq 0 ]] || { echo "Unsafe /opt/moory ownership" >&2; exit 1; }
  [[ $(git -C "$INSTALL_DIR" remote get-url origin) == "$REPO_URL" ]] || { echo "Unexpected Moory origin" >&2; exit 1; }
  git -C "$INSTALL_DIR" fetch --prune --tags origin
  if [[ -n $REF ]]; then
    # A bare commit may not be in the shallow clone yet; fetch it by SHA
    # (GitHub serves reachable commits) before checking it out.
    if ! git -C "$INSTALL_DIR" rev-parse --verify --quiet "${REF}^{commit}" >/dev/null; then
      git -C "$INSTALL_DIR" fetch origin "$REF" \
        || die "Pinned ref $REF could not be fetched"
    fi
    git -C "$INSTALL_DIR" checkout --detach "$REF"
  else
    # A previous pinned install leaves a detached HEAD; return to main
    # before fast-forwarding so an unpinned rerun tracks main again.
    if ! git -C "$INSTALL_DIR" symbolic-ref --quiet HEAD >/dev/null; then
      git -C "$INSTALL_DIR" checkout main
    fi
    git -C "$INSTALL_DIR" pull --ff-only origin main
  fi
else
  rm -rf /opt/moory
  if [[ -z $REF ]]; then
    git clone --depth 1 --branch main "$REPO_URL" "$INSTALL_DIR"
  elif [[ $REF =~ ^[0-9a-f]{40}$ ]]; then
    # Exact commit: clone, then fetch and detach at that commit so the
    # install is the pinned version even if main has moved since.
    git clone --depth 1 --branch main "$REPO_URL" "$INSTALL_DIR"
    if ! git -C "$INSTALL_DIR" rev-parse --verify --quiet "${REF}^{commit}" >/dev/null; then
      git -C "$INSTALL_DIR" fetch --depth 1 origin "$REF" \
        || die "Pinned commit $REF could not be fetched"
    fi
    git -C "$INSTALL_DIR" checkout --detach "$REF"
  else
    git clone --depth 1 --branch "$REF" "$REPO_URL" "$INSTALL_DIR"
  fi
fi
}
mq_run Download 1 2 "downloading Moory source" fetch_source
mq_bar Download 2 2 "download complete"; mq_next_line
if [[ -n $REF ]]; then
  HEAD_COMMIT=$(git -C "$INSTALL_DIR" rev-parse --verify HEAD)
  if [[ $REF =~ ^[0-9a-f]{40}$ && $HEAD_COMMIT != "$REF" ]]; then
    die "Checkout is at $HEAD_COMMIT, not the pinned commit $REF"
  fi
  export MOORY_SOURCE_REF="$REF"
  printf 'Installing pinned Moory source: ref=%s commit=%s\n' "$REF" "$HEAD_COMMIT" >>"$MQ_LOG"
fi

INSTALLER_ARGS=()
if [[ $UNATTENDED -eq 1 ]]; then
  INSTALLER_ARGS+=(--unattended)
  [[ -z $ANSWER_FILE ]] || INSTALLER_ARGS+=(--config "$ANSWER_FILE")
  exec "$INSTALL_DIR/scripts/install.sh" "${INSTALLER_ARGS[@]}"
fi
if [[ -r /dev/tty ]]; then
  exec "$INSTALL_DIR/scripts/install.sh" </dev/tty
else
  exec "$INSTALL_DIR/scripts/install.sh"
fi
