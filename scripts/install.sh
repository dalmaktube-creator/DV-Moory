#!/usr/bin/env bash
set -Eeuo pipefail

[[ ${EUID} -eq 0 ]] || { echo "Run: sudo ./scripts/install.sh" >&2; exit 1; }
[[ -r /etc/os-release ]] || { echo "Operating system version could not be detected." >&2; exit 1; }
. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
  ubuntu:22.04|ubuntu:24.04|debian:12|debian:13) ;;
  *) echo "Moory supports Ubuntu 22.04, Ubuntu 24.04, Debian 12 and Debian 13; this server is ${PRETTY_NAME:-unknown}." >&2; exit 1 ;;
esac

SOURCE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
INSTALL_CONFIG=/etc/moory/install.env
INSTALL_MANIFEST=/etc/moory/install-manifest.json

die() { echo "$*" >&2; [[ -z ${MQ_LOG:-} ]] || echo "Full log: $MQ_LOG" >&2; exit 1; }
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
mq_init_log install

# --- Arguments -------------------------------------------------------------
# Interactive (default): prompts on /dev/tty, exactly as before.
# Unattended: --unattended [--config FILE]. Values come from the answer
# file first, then the environment, then an existing install.env, then
# built-in defaults. No prompt is ever shown; anything missing or invalid
# fails before the system is touched. Secrets are never accepted as
# values: only paths to root-only secret files (mode 600 or stricter),
# so no secret can land in argv, the environment, or a log line.
UNATTENDED=0
ANSWER_FILE=${MOORY_INSTALL_CONFIG_FILE:-}
while [[ $# -gt 0 ]]; do
  case "$1" in
    --unattended) UNATTENDED=1; shift ;;
    --config)
      [[ $# -ge 2 ]] || die "--config requires a file path"
      ANSWER_FILE=$2; UNATTENDED=1; shift 2 ;;
    --config=*) ANSWER_FILE=${1#--config=}; UNATTENDED=1; shift ;;
    -h|--help)
      cat <<'EOF'
Usage: sudo ./scripts/install.sh [--unattended [--config FILE]]

Without flags the installer is interactive. With --unattended it never
prompts: settings come from the answer file (KEY=VALUE lines, root-owned,
mode 600 or stricter), the environment, an existing install.env, or
defaults. Recognised keys: MOORY_ROOT, MOORY_PORT, MOORY_DOMAIN,
MOORY_HTTPS_PORT, MOORY_CONFIGURE_CADDY, MOORY_TOOL_PROFILE,
MOORY_READ_ONLY, MOORY_LEGACY_TOKEN_DISABLED, MOORY_SOURCE_REF,
MOORY_GITHUB_AUTH_MODE (fine_grained_pat|github_app|existing|none),
MOORY_GITHUB_TOKEN_FILE, MOORY_GITHUB_APP_ID,
MOORY_GITHUB_INSTALLATION_ID, MOORY_GITHUB_OWNER,
MOORY_GITHUB_PRIVATE_KEY_FILE. Secret values themselves are never
accepted; only paths to root-only secret files.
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

config_value() {
  local key=$1
  [[ -r $INSTALL_CONFIG ]] || return 0
  sed -n "s/^${key}=//p" "$INSTALL_CONFIG" | tail -n 1
}

# A file that carries settings or secrets must be a regular file owned by
# the invoking user (root in production), not a symlink, and unreadable
# by group/other.
require_secure_file() {
  local path=$1 label=$2 owner mode
  [[ -f $path && ! -L $path ]] || die "$label is not a regular file: $path"
  owner=$(stat -c '%u' "$path")
  [[ $owner -eq $EUID ]] || die "$label must be owned by root: $path"
  mode=$(stat -c '%a' "$path")
  (( (8#$mode & 8#077) == 0 )) || die "$label must have mode 600 or stricter: $path"
}

declare -A ANSWER=()
if [[ -n $ANSWER_FILE ]]; then
  require_secure_file "$ANSWER_FILE" "Install answer file"
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}
    [[ $line =~ ^[[:space:]]*$ || $line =~ ^[[:space:]]*# ]] && continue
    [[ $line =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || die "Invalid line in install answer file (expected KEY=VALUE)"
    key=${BASH_REMATCH[1]}; value=${BASH_REMATCH[2]}
    case "$key" in
      MOORY_ROOT|MOORY_PORT|MOORY_DOMAIN|MOORY_HTTPS_PORT|\
      MOORY_CONFIGURE_CADDY|MOORY_TOOL_PROFILE|MOORY_READ_ONLY|\
      MOORY_LEGACY_TOKEN_DISABLED|MOORY_SOURCE_REF|\
      MOORY_GITHUB_AUTH_MODE|MOORY_GITHUB_TOKEN_FILE|MOORY_GITHUB_APP_ID|\
      MOORY_GITHUB_INSTALLATION_ID|MOORY_GITHUB_OWNER|\
      MOORY_GITHUB_PRIVATE_KEY_FILE) ;;
      *) die "Unknown key in install answer file: $key" ;;
    esac
    [[ -z ${ANSWER[$key]+set} ]] || die "Duplicate key in install answer file: $key"
    # No recognised value needs whitespace, quotes or shell metacharacters;
    # rejecting them keeps the answer file from ever becoming code.
    [[ $value != *[[:space:]\"\'\\\$\`\;\<\>\|\&]* ]] || die "Invalid value for $key in install answer file"
    ANSWER[$key]=$value
  done < "$ANSWER_FILE"
fi

# setting KEY DEFAULT: answer file, then environment (unattended only),
# then existing install.env, then DEFAULT. Empty counts as unset except
# where the caller handles it explicitly.
setting() {
  local key=$1 default=${2:-} value=
  if [[ -n ${ANSWER[$key]:-} ]]; then value=${ANSWER[$key]}
  elif [[ $UNATTENDED -eq 1 && -n ${!key:-} ]]; then value=${!key}
  else value=$(config_value "$key"); fi
  printf '%s' "${value:-$default}"
}
setting_provided() {
  local key=$1
  [[ -n ${ANSWER[$key]:-} ]] || { [[ $UNATTENDED -eq 1 && -n ${!key:-} ]]; }
}

ask_default() {
  local prompt=$1 default=$2 value
  printf '\033[38;5;45m%s\033[0m [%s]: ' "$prompt" "$default" > /dev/tty
  IFS= read -r value < /dev/tty || true
  printf '%s' "${value:-$default}"
}

DEFAULT_ROOT=$(setting MOORY_ROOT /srv/moory)
DEFAULT_PORT=$(setting MOORY_PORT 8787)
DEFAULT_DOMAIN=$(setting MOORY_DOMAIN)
DEFAULT_HTTPS_PORT=$(setting MOORY_HTTPS_PORT)
if [[ -z $DEFAULT_HTTPS_PORT ]]; then
  if [[ -n $DEFAULT_DOMAIN ]]; then DEFAULT_HTTPS_PORT=443; else DEFAULT_HTTPS_PORT=8443; fi
fi

if [[ $UNATTENDED -eq 1 ]]; then
  ROOT=$DEFAULT_ROOT
  PORT=$DEFAULT_PORT
  DOMAIN=$DEFAULT_DOMAIN
  HTTPS_PORT=$DEFAULT_HTTPS_PORT
else
  printf '\033[38;5;39m╔══════════════════════════════════════════════════════════════╗\033[0m\n'
  printf '\033[38;5;39m║\033[0m  \033[1;38;5;45mMOORY INSTALLER\033[0m  Secure GitHub ↔ MCP bridge                  \033[38;5;39m║\033[0m\n'
  printf '\033[38;5;39m╚══════════════════════════════════════════════════════════════╝\033[0m\n\n'
  printf 'Choose the local runtime settings. Press Enter to use each default.\n\n'
  ROOT=$(ask_default "Data path" "$DEFAULT_ROOT")
  PORT=$(ask_default "Local MCP port" "$DEFAULT_PORT")
  DOMAIN=$(ask_default "Public MCP domain (or type skip)" "${DEFAULT_DOMAIN:-skip}")
  HTTPS_PORT=$(ask_default "Public HTTPS port (8443 recommended; 9443 alternative)" "$DEFAULT_HTTPS_PORT")
fi
[[ $DOMAIN == skip ]] && DOMAIN=

[[ $ROOT =~ ^/srv/[A-Za-z0-9][A-Za-z0-9._-]{1,63}$ ]] || die "Data path must be a simple directory directly under /srv"
[[ ! -L $ROOT ]] || die "Data path must not be a symbolic link"
[[ $PORT =~ ^[1-9][0-9]*$ && $PORT -ge 1024 && $PORT -le 65535 ]] || die "Port must be between 1024 and 65535"
[[ $HTTPS_PORT =~ ^[1-9][0-9]{1,4}$ && ( $HTTPS_PORT -eq 443 || $HTTPS_PORT -ge 1024 ) && $HTTPS_PORT -le 65535 && $HTTPS_PORT -ne $PORT ]] || die "Invalid public HTTPS port or collision with local MCP port"
if [[ -n $DOMAIN ]]; then
  [[ $DOMAIN =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && $DOMAIN == *.* && $DOMAIN != *..* ]] || die "Invalid domain name"
fi

# --- Optional profile flags (written only when explicitly provided; an
# existing value is otherwise preserved verbatim below) -------------------
TOOL_PROFILE=; READ_ONLY=; LEGACY_DISABLED=
if setting_provided MOORY_TOOL_PROFILE; then
  TOOL_PROFILE=$(setting MOORY_TOOL_PROFILE)
  case "$TOOL_PROFILE" in
    all|core|research|github) ;;
    *) die "MOORY_TOOL_PROFILE must be all, core, research or github" ;;
  esac
fi
normalize_bool() {
  case "$1" in
    1|true) printf '1' ;;
    0|false) printf '0' ;;
    *) return 1 ;;
  esac
}
if setting_provided MOORY_READ_ONLY; then
  READ_ONLY=$(normalize_bool "$(setting MOORY_READ_ONLY)") || die "MOORY_READ_ONLY must be 0, 1, true or false"
fi
if setting_provided MOORY_LEGACY_TOKEN_DISABLED; then
  LEGACY_DISABLED=$(normalize_bool "$(setting MOORY_LEGACY_TOKEN_DISABLED)") || die "MOORY_LEGACY_TOKEN_DISABLED must be 0, 1, true or false"
fi

# --- Source pin -------------------------------------------------------------
# MOORY_SOURCE_REF names the exact ref/commit this install must be (the
# bootstrap checks it out; a direct run verifies it). The resolved commit
# is recorded in install.env and the install manifest so a later transfer
# can reproduce this exact version instead of whatever main is then.
# Deliberately not read back from an existing install.env: reinstalling
# from a newer checkout must not be blocked by the previous install's pin.
SOURCE_REF=${ANSWER[MOORY_SOURCE_REF]:-}
[[ -n $SOURCE_REF ]] || SOURCE_REF=${MOORY_SOURCE_REF:-}
[[ -n $SOURCE_REF ]] || SOURCE_REF=${MOORY_INSTALL_REF:-}
SOURCE_COMMIT=
if [[ -n $SOURCE_REF ]]; then
  [[ $SOURCE_REF =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && $SOURCE_REF != *..* && $SOURCE_REF != *//* && $SOURCE_REF != */ ]] \
    || die "Invalid MOORY_SOURCE_REF"
fi
if [[ -d $SOURCE_DIR/.git ]] && command -v git >/dev/null; then
  SOURCE_COMMIT=$(git -C "$SOURCE_DIR" rev-parse --verify HEAD 2>/dev/null || true)
  [[ $SOURCE_COMMIT =~ ^[0-9a-f]{40}$ ]] || SOURCE_COMMIT=
fi
if [[ -n $SOURCE_REF ]]; then
  [[ -n $SOURCE_COMMIT ]] || die "MOORY_SOURCE_REF is set but the source checkout commit cannot be verified"
  if [[ $SOURCE_REF =~ ^[0-9a-f]{40}$ && $SOURCE_REF != "$SOURCE_COMMIT" ]]; then
    die "Source checkout is at $SOURCE_COMMIT, not the pinned commit $SOURCE_REF"
  fi
fi

# --- Unattended GitHub auth + Caddy choices (validated before any change) --
AUTH_MODE=; TOKEN_FILE=; APP_ID=; INSTALLATION_ID=; GH_OWNER=; KEY_FILE=
CONFIGURE_CADDY=
if [[ $UNATTENDED -eq 1 ]]; then
  [[ -z ${MOORY_GITHUB_TOKEN:-} && -z ${GITHUB_TOKEN:-} ]] \
    || die "Refusing a GitHub token from the environment; use MOORY_GITHUB_TOKEN_FILE"
  AUTH_MODE=$(setting MOORY_GITHUB_AUTH_MODE)
  if [[ -z $AUTH_MODE ]]; then
    if [[ -r $ROOT/config/github-auth.env ]]; then
      AUTH_MODE=existing
    else
      die "MOORY_GITHUB_AUTH_MODE is required for unattended install (fine_grained_pat, github_app, existing or none)"
    fi
  fi
  case "$AUTH_MODE" in
    fine_grained_pat)
      TOKEN_FILE=$(setting MOORY_GITHUB_TOKEN_FILE)
      [[ -n $TOKEN_FILE ]] || die "MOORY_GITHUB_TOKEN_FILE is required for fine_grained_pat mode"
      require_secure_file "$TOKEN_FILE" "GitHub token file"
      token_value=$(cat "$TOKEN_FILE")
      [[ ${#token_value} -ge 20 && $token_value != *[[:space:]]* ]] || die "The GitHub token file content format is invalid"
      unset token_value
      ;;
    github_app)
      APP_ID=$(setting MOORY_GITHUB_APP_ID)
      INSTALLATION_ID=$(setting MOORY_GITHUB_INSTALLATION_ID)
      GH_OWNER=$(setting MOORY_GITHUB_OWNER)
      KEY_FILE=$(setting MOORY_GITHUB_PRIVATE_KEY_FILE)
      [[ $APP_ID =~ ^[0-9]+$ ]] || die "Invalid MOORY_GITHUB_APP_ID"
      [[ $INSTALLATION_ID =~ ^[0-9]+$ ]] || die "Invalid MOORY_GITHUB_INSTALLATION_ID"
      [[ $GH_OWNER =~ ^[A-Za-z0-9-]+$ ]] || die "Invalid MOORY_GITHUB_OWNER"
      [[ -n $KEY_FILE ]] || die "MOORY_GITHUB_PRIVATE_KEY_FILE is required for github_app mode"
      require_secure_file "$KEY_FILE" "GitHub App private key file"
      openssl pkey -in "$KEY_FILE" -check -noout >/dev/null 2>&1 || die "GitHub App private key validation failed"
      ;;
    existing)
      [[ -r $ROOT/config/github-auth.env ]] || die "MOORY_GITHUB_AUTH_MODE=existing but no GitHub authentication is configured yet"
      ;;
    none) ;;
    *) die "MOORY_GITHUB_AUTH_MODE must be fine_grained_pat, github_app, existing or none" ;;
  esac
  if setting_provided MOORY_CONFIGURE_CADDY; then
    CONFIGURE_CADDY=$(normalize_bool "$(setting MOORY_CONFIGURE_CADDY)") || die "MOORY_CONFIGURE_CADDY must be 0, 1, true or false"
  elif [[ -n $DOMAIN ]]; then
    CONFIGURE_CADDY=1
  else
    CONFIGURE_CADDY=0
  fi
  [[ $CONFIGURE_CADDY -eq 0 || -n $DOMAIN ]] || die "MOORY_CONFIGURE_CADDY=1 requires MOORY_DOMAIN"
  printf 'Unattended install: root=%s port=%s domain=%s https_port=%s github_auth=%s configure_caddy=%s source_ref=%s source_commit=%s\n' \
    "$ROOT" "$PORT" "${DOMAIN:-none}" "$HTTPS_PORT" "$AUTH_MODE" "$CONFIGURE_CADDY" \
    "${SOURCE_REF:-none}" "${SOURCE_COMMIT:-unknown}" >>"$MQ_LOG"
fi

# Extra keys already in install.env (tool profile, legacy-token flag,
# operator additions, future keys) survive a reinstall. Only the keys
# this installer manages are replaced; everything else is carried over
# verbatim, last occurrence winning. Losing MOORY_LEGACY_TOKEN_DISABLED
# here would silently resurrect the legacy token.
MANAGED_KEYS=" MOORY_ROOT MOORY_PORT MOORY_DOMAIN MOORY_HTTPS_PORT MOORY_PUBLIC_URL MOORY_SOURCE_REF MOORY_SOURCE_COMMIT "
[[ -z $TOOL_PROFILE ]] || MANAGED_KEYS+="MOORY_TOOL_PROFILE "
[[ -z $READ_ONLY ]] || MANAGED_KEYS+="MOORY_READ_ONLY "
[[ -z $LEGACY_DISABLED ]] || MANAGED_KEYS+="MOORY_LEGACY_TOKEN_DISABLED "
CADDY_CONFIGURED=
if [[ $UNATTENDED -eq 1 ]]; then
  CADDY_CONFIGURED=$CONFIGURE_CADDY
elif [[ -n $DOMAIN ]]; then
  CADDY_CONFIGURED=1
fi
[[ -z $CADDY_CONFIGURED ]] || MANAGED_KEYS+="MOORY_CADDY_CONFIGURED "
declare -A PRESERVED=()
PRESERVED_ORDER=()
if [[ -r $INSTALL_CONFIG ]]; then
  while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^([A-Z][A-Z0-9_]*)= ]] || continue
    key=${BASH_REMATCH[1]}
    [[ $MANAGED_KEYS == *" $key "* ]] && continue
    [[ -n ${PRESERVED[$key]+set} ]] || PRESERVED_ORDER+=("$key")
    PRESERVED[$key]=$line
  done < "$INSTALL_CONFIG"
fi


# --- Fresh-install preflight (before apt or any system change) -------
# Fail early and clearly on a server that cannot run Moory, instead of
# half-installing and failing in setup: source completeness, disk,
# memory, systemd, and (on a fresh install) the ports Moory/Caddy need.
# A reinstall keeps its running services, so its ports are not judged.
preflight_install() {
  local required ancestor available_kb mem_kb listener
  for required in requirements.lock src/moory/server.py \
      scripts/healthcheck.sh scripts/moory scripts/moory-setup \
      systemd/moory.service systemd/moory-fetch.service \
      systemd/moory-fetch.timer systemd/moory-test-broker.service \
      systemd/moory-tests.slice \
      systemd/moory-update-recovery.service \
      systemd/moory-update-recovery-health.service; do
    [[ -f $SOURCE_DIR/$required ]] \
      || die "Install source is incomplete: missing $required"
  done
  command -v systemctl >/dev/null 2>&1 \
    || die "systemd (systemctl) is required but was not found"
  case "${MOORY_HEALTHCHECK_PUBLIC:-}" in
    ''|0|false|1|true) ;;
    *) die "MOORY_HEALTHCHECK_PUBLIC must be 0, 1, true or false" ;;
  esac
  for ancestor in "$ROOT" /usr/local/lib; do
    while [[ ! -d $ancestor ]]; do ancestor=$(dirname "$ancestor"); done
    available_kb=$(df -Pk "$ancestor" 2>/dev/null \
      | awk 'NR == 2 {print $4}')
    [[ $available_kb =~ ^[0-9]+$ ]] || continue
    (( available_kb >= 1048576 )) \
      || die "At least 1 GiB free disk is required on $ancestor"
  done
  if [[ -r /proc/meminfo ]]; then
    mem_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
    if [[ $mem_kb =~ ^[0-9]+$ ]] && (( mem_kb < 524288 )); then
      die "At least 512 MiB RAM is required"
    fi
  fi
  if [[ ! -r $INSTALL_CONFIG \
      && ! -f /etc/systemd/system/moory.service ]]; then
    port_in_use() {
      local port=$1
      if command -v ss >/dev/null 2>&1; then
        listener=$(ss -H -ltnp "sport = :$port" 2>/dev/null || true)
        [[ -n $listener ]] || return 1
        printf '%s' "$listener"
        return 0
      fi
      (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null || return 1
      printf 'unknown listener'
    }
    if listener=$(port_in_use "$PORT"); then
      die "Local MCP port $PORT is already in use: $listener"
    fi
    if [[ -n $DOMAIN && ${CADDY_CONFIGURED:-1} != 0 ]] \
        && listener=$(port_in_use "$HTTPS_PORT"); then
      # An existing Caddy may already own the HTTPS port; the setup
      # adds Moory's site to it. Anything else would block Caddy.
      [[ $listener == *'"caddy"'* ]] \
        || die "Public HTTPS port $HTTPS_PORT is already in use: $listener"
    fi
  fi
  printf 'Preflight: ok (root=%s port=%s https_port=%s)\n' \
    "$ROOT" "$PORT" "$HTTPS_PORT" >>"$MQ_LOG"
}
preflight_install

export DEBIAN_FRONTEND=noninteractive
install_packages() {
  apt-get update && NEEDRESTART_MODE=l apt-get install --no-upgrade -y python3 python3-venv python3-pip git openssh-client curl ca-certificates openssl age iproute2 && "$SOURCE_DIR/scripts/ensure-caddy.sh"
  command -v age >/dev/null 2>&1 && command -v age-keygen >/dev/null 2>&1 && command -v caddy >/dev/null 2>&1
}
mq_run Install 0 4 "installing system packages" install_packages
python3 - <<'PY'
import sys
if sys.version_info < (3, 10):
    raise SystemExit("Moory requires Python 3.10 or newer")
PY
# No finish_line here: the next mq_run reuses this same bar line,
# so the terminal shows one evolving Install bar, not duplicates.
mq_bar Install 1 4 "preparing configuration"

if ! id moory >/dev/null 2>&1; then
  # useradd warns on stderr when the home dir already exists (e.g. a
  # transferred /srv/moory); that warning used to break into the
  # middle of the progress bar. It belongs in the log.
  useradd --system --home-dir "$ROOT" --create-home --shell /usr/sbin/nologin moory \
    >>"$MQ_LOG" 2>&1
fi
install -d -o root -g moory -m 750 /etc/moory
PUBLIC_URL=
if [[ -n $DOMAIN ]]; then
  PUBLIC_URL="https://${DOMAIN}"
  [[ $HTTPS_PORT == 443 ]] || PUBLIC_URL+=":${HTTPS_PORT}"
fi
TMP_CONFIG=$(mktemp /etc/moory/.install.env.XXXXXX)
{
  printf 'MOORY_ROOT=%s\n' "$ROOT"
  printf 'MOORY_PORT=%s\n' "$PORT"
  printf 'MOORY_DOMAIN=%s\n' "$DOMAIN"
  printf 'MOORY_HTTPS_PORT=%s\n' "$HTTPS_PORT"
  [[ -z $PUBLIC_URL ]] || printf 'MOORY_PUBLIC_URL=%s\n' "$PUBLIC_URL"
  [[ -z $CADDY_CONFIGURED ]] || printf 'MOORY_CADDY_CONFIGURED=%s\n' "$CADDY_CONFIGURED"
  [[ -z $TOOL_PROFILE ]] || printf 'MOORY_TOOL_PROFILE=%s\n' "$TOOL_PROFILE"
  [[ -z $READ_ONLY ]] || printf 'MOORY_READ_ONLY=%s\n' "$READ_ONLY"
  [[ -z $LEGACY_DISABLED ]] || printf 'MOORY_LEGACY_TOKEN_DISABLED=%s\n' "$LEGACY_DISABLED"
  [[ -z $SOURCE_REF ]] || printf 'MOORY_SOURCE_REF=%s\n' "$SOURCE_REF"
  [[ -z $SOURCE_COMMIT ]] || printf 'MOORY_SOURCE_COMMIT=%s\n' "$SOURCE_COMMIT"
  for key in "${PRESERVED_ORDER[@]}"; do printf '%s\n' "${PRESERVED[$key]}"; done
} > "$TMP_CONFIG"
chown root:moory "$TMP_CONFIG"; chmod 640 "$TMP_CONFIG"
mv "$TMP_CONFIG" "$INSTALL_CONFIG"

# Root is traversal-only (711, no listing) so the sandbox
# DynamicUser can reach $ROOT/venv/bin/python; every sensitive
# subdirectory below keeps its own 750/700 mode.
install -d -o moory -g moory -m 711 "$ROOT"
install -d -o moory -g moory -m 750 "$ROOT/app" "$ROOT/repos" "$ROOT/logs"
install -d -o moory -g moory -m 750 "$ROOT/state"
install -d -o root -g moory -m 750 "$ROOT/config"
install -d -o moory -g moory -m 700 "$ROOT/.ssh"

install_python_env() {
  # a+rX: the sandbox DynamicUser must read pyvenv.cfg and
  # site-packages; a strict root umask would leave the venv
  # 640/750 root-owned and every package import would fail.
  python3 -m venv "$ROOT/venv" && "$ROOT/venv/bin/pip" install --require-hashes -r "$SOURCE_DIR/requirements.lock" && "$ROOT/venv/bin/pip" check && chmod -R a+rX "$ROOT/venv"
}
mq_run Install 1 4 "installing Python dependencies" install_python_env
mq_bar Install 2 4 "installing Moory files"
# Stamp which dependency lock built this venv, so a later update can
# safely reuse it when the lock is unchanged.
printf '%s %s\n' "$(sha256sum "$SOURCE_DIR/requirements.lock" | cut -d' ' -f1)" \
  "$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')" \
  > "$ROOT/venv/.moory-deps"
# Generic app-module copy (phase 2b): every src/moory/*.py ships, so a
# new module can never be silently left behind by the installer.
for module in "$SOURCE_DIR"/src/moory/*.py; do
  name=$(basename "$module")
  [[ $name =~ ^(__init__|[a-z][a-z0-9_]*)\.py$ && ! -L $module ]] || { echo "Unsafe app module: $module" >&2; exit 1; }
  install -o moory -g moory -m 640 "$module" "$ROOT/app/$name"
done
"$ROOT/venv/bin/python" -m py_compile "$ROOT"/app/*.py

[[ -f "$ROOT/config/projects.json" ]] || printf '{}\n' > "$ROOT/config/projects.json"
chown root:moory "$ROOT/config/projects.json"; chmod 640 "$ROOT/config/projects.json"
cat > "$ROOT/.ssh/known_hosts" <<'EOF'
github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabH5C9okWi0dh2l9GKJl
EOF
chown moory:moory "$ROOT/.ssh/known_hosts"; chmod 600 "$ROOT/.ssh/known_hosts"

install -o root -g root -m 755 "$SOURCE_DIR/scripts/moory" /usr/local/bin/moory
install -d -o root -g root -m 755 /usr/local/lib/moory
install -o root -g root -m 755 "$SOURCE_DIR/scripts/update.sh" /usr/local/lib/moory/update.sh
install -o root -g root -m 755 "$SOURCE_DIR/scripts/update-log.py" /usr/local/lib/moory/update-log.py
install -o root -g root -m 755 "$SOURCE_DIR/scripts/import-quick-repos.py" /usr/local/lib/moory/import-quick-repos.py
install -o root -g root -m 755 "$SOURCE_DIR/scripts/uninstall.sh" /usr/local/lib/moory/uninstall.sh
install -o root -g root -m 755 "$SOURCE_DIR/scripts/healthcheck.sh" /usr/local/lib/moory/healthcheck.sh
install -o root -g root -m 755 "$SOURCE_DIR/scripts/lab-health.sh" /usr/local/lib/moory/lab-health.sh
install -o root -g root -m 755 "$SOURCE_DIR/scripts/migrate-caddy-auth.sh" /usr/local/lib/moory/migrate-caddy-auth.sh
install -o root -g root -m 755 "$SOURCE_DIR/scripts/fetch.sh" /usr/local/lib/moory/fetch.sh
install -o root -g root -m 755 "$SOURCE_DIR/scripts/restore.sh" /usr/local/lib/moory/restore.sh
install -o root -g root -m 755 "$SOURCE_DIR/scripts/transfer.py" /usr/local/lib/moory/transfer.py
# Root-owned test broker (phase 2b): the broker and its schema module
# must not be writable by the moory user, or the sandbox boundary falls.
install -o root -g root -m 755 "$SOURCE_DIR/src/moory/test_broker.py" /usr/local/lib/moory/test-broker.py
install -o root -g root -m 644 "$SOURCE_DIR/src/moory/test_profiles.py" /usr/local/lib/moory/test_profiles.py
install -o root -g root -m 644 "$SOURCE_DIR/src/moory/test_activation.py" /usr/local/lib/moory/test_activation.py
# Execution policy defaults to disabled and is never overwritten.
if [[ ! -f /etc/moory/test-execution.json ]]; then
  printf '{\n  "enabled": false,\n  "root": "%s"\n}\n' "$ROOT" > /etc/moory/test-execution.json
fi
# Repair operator-file ownership even when the files already existed
# (preserve/reinstall): root:root 640 projects.json crash-loops Moory.
install -d -o root -g moory -m 750 "$ROOT/config"
for operator_file in "$ROOT/config/projects.json" \
    /etc/moory/test-execution.json /etc/moory/test-resources.json; do
  if [[ -f $operator_file && ! -L $operator_file ]]; then
    chown root:moory "$operator_file"; chmod 640 "$operator_file"
  fi
done
install -o root -g root -m 755 "$SOURCE_DIR/scripts/moory-setup" /usr/local/bin/moory-setup
install -o root -g root -m 755 "$SOURCE_DIR/scripts/configure-caddy.sh" /usr/local/bin/moory-configure-caddy
install -o root -g root -m 755 "$SOURCE_DIR/scripts/ensure-caddy.sh" /usr/local/lib/moory/ensure-caddy.sh
sed "s|@MOORY_ROOT@|$ROOT|g" "$SOURCE_DIR/systemd/moory.service" > /etc/systemd/system/moory.service
chmod 644 /etc/systemd/system/moory.service
install -o root -g root -m 644 "$SOURCE_DIR/systemd/moory-fetch.service" /etc/systemd/system/moory-fetch.service
install -o root -g root -m 644 "$SOURCE_DIR/systemd/moory-fetch.timer" /etc/systemd/system/moory-fetch.timer
install -o root -g root -m 644 "$SOURCE_DIR/systemd/moory-test-broker.service" /etc/systemd/system/moory-test-broker.service
install -o root -g root -m 644 "$SOURCE_DIR/systemd/moory-tests.slice" /etc/systemd/system/moory-tests.slice
# Boot-recovery units are never enabled: moory.service pulls them
# in with Wants= on every start and their ConditionPathExists on
# the update journal keeps them no-ops on a healthy install.
install -o root -g root -m 644 "$SOURCE_DIR/systemd/moory-update-recovery.service" /etc/systemd/system/moory-update-recovery.service
install -o root -g root -m 644 "$SOURCE_DIR/systemd/moory-update-recovery-health.service" /etc/systemd/system/moory-update-recovery-health.service
# Re-apply the operator's test-resource allocation to the slice caps
# (the allocation file itself is never overwritten here).
if [[ -f /etc/moory/test-resources.json ]]; then
  python3 /usr/local/lib/moory/test_activation.py apply-resources >/dev/null \
    || echo "Warning: stored test-resource allocation could not be applied to the slice" >&2
fi
mq_run Install 2 4 "installing Moory files" systemctl daemon-reload
# Deliberately not enabled: test execution stays off until the operator
# runs the escape self-test and enables it explicitly (phase 2b).

run_setup() {
  if [[ $UNATTENDED -eq 1 ]]; then
    MOORY_ROOT="$ROOT" MOORY_PORT="$PORT" MOORY_DOMAIN="$DOMAIN" MOORY_HTTPS_PORT="$HTTPS_PORT" \
    MOORY_UNATTENDED=1 MOORY_GITHUB_AUTH_MODE="$AUTH_MODE" \
    MOORY_GITHUB_TOKEN_FILE="$TOKEN_FILE" MOORY_GITHUB_APP_ID="$APP_ID" \
    MOORY_GITHUB_INSTALLATION_ID="$INSTALLATION_ID" MOORY_GITHUB_OWNER="$GH_OWNER" \
    MOORY_GITHUB_PRIVATE_KEY_FILE="$KEY_FILE" MOORY_CONFIGURE_CADDY="$CONFIGURE_CADDY" \
      /usr/local/bin/moory-setup
  else
    MOORY_ROOT="$ROOT" MOORY_PORT="$PORT" MOORY_DOMAIN="$DOMAIN" MOORY_HTTPS_PORT="$HTTPS_PORT" /usr/local/bin/moory-setup
  fi
}
if [[ $UNATTENDED -eq 1 ]]; then
  mq_run Install 3 4 "configuring Moory" run_setup
else
  mq_bar Install 3 4 "configuring Moory"; mq_finish_line
  run_setup
fi


# Health gate: setup returning success is not proof Moory serves.
# Poll the installed local health check (public only when explicitly
# requested, so a staged install before DNS cutover still passes on
# local health) and record the manifest only once it is healthy.
mq_bar Install 3 4 "health check"
HEALTH_ARGS=(--local)
case "${MOORY_HEALTHCHECK_PUBLIC:-}" in
  1|true) HEALTH_ARGS=(--public) ;;
esac
HEALTHY=0
health_deadline=$((SECONDS + 60))
while (( SECONDS < health_deadline )); do
  if /usr/local/lib/moory/healthcheck.sh "${HEALTH_ARGS[@]}" \
      >>"$MQ_LOG" 2>&1; then
    HEALTHY=1
    break
  fi
  if systemctl is-failed --quiet moory 2>/dev/null; then
    break
  fi
  sleep 1
done
(( HEALTHY == 1 )) || die "Moory was installed but the health check failed; inspect: journalctl -u moory -n 50 --no-pager"

# Install manifest: the exact source this server runs, recorded after a
# successful setup. A transfer pins the new server to source_commit
# instead of whatever the default branch contains on that day. All values
# were validated above to a JSON-safe charset; no secret is recorded.
TMP_MANIFEST=$(mktemp /etc/moory/.install-manifest.XXXXXX)
{
  printf '{\n'
  printf '  "schema": 1,\n'
  if [[ -n $SOURCE_REF ]]; then printf '  "source_ref": "%s",\n' "$SOURCE_REF"; else printf '  "source_ref": null,\n'; fi
  if [[ -n $SOURCE_COMMIT ]]; then printf '  "source_commit": "%s",\n' "$SOURCE_COMMIT"; else printf '  "source_commit": null,\n'; fi
  printf '  "root": "%s",\n' "$ROOT"
  printf '  "port": %s,\n' "$PORT"
  printf '  "domain": "%s",\n' "$DOMAIN"
  printf '  "https_port": %s,\n' "$HTTPS_PORT"
  if [[ $UNATTENDED -eq 1 ]]; then printf '  "unattended": true,\n'; else printf '  "unattended": false,\n'; fi
  printf '  "installed_at": "%s"\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '}\n'
} > "$TMP_MANIFEST"
chown root:moory "$TMP_MANIFEST"; chmod 640 "$TMP_MANIFEST"
mv "$TMP_MANIFEST" "$INSTALL_MANIFEST"
mq_bar Install 4 4 "install complete"; mq_finish_line
printf 'Full install log: %s\n' "$MQ_LOG"
