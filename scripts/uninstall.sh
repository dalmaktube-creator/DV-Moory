#!/usr/bin/env bash
# Full Moory uninstall (purge): removes everything Moory installed or
# created on this server -- services/timers/slice, lab, test broker,
# Caddy sites + certificates for Moory domains, users/groups, config,
# state, tokens, logs, backups and local project clones -- while
# leaving shared software (Caddy itself, packages, firewall rules,
# the system journal) and unrelated services (Xray, /srv/dv-dev)
# untouched, and reporting exactly what was removed and what remains.
#
# The whole body lives in main() so bash has parsed the entire script
# before it deletes /usr/local/lib/moory (which contains this file).
set -Eeuo pipefail

main() {
  local PREFIX=${MOORY_UNINSTALL_PREFIX:-}
  local ASSUME_YES=0 arg
  for arg in "$@"; do
    case "$arg" in
      --yes) ASSUME_YES=1 ;;
      *) echo "Unknown argument: $arg" >&2; return 2 ;;
    esac
  done

  # Sandbox prefix exists only so CI can simulate a full install tree.
  # It is refused unless the target carries an explicit marker file,
  # and --yes is honoured only inside that sandbox: on a real server
  # the operator must always type YES.
  if [[ -n $PREFIX ]]; then
    [[ $PREFIX == /* && $PREFIX != / && -f $PREFIX/.moory-uninstall-sandbox ]] || {
      echo "Refusing unsafe uninstall prefix" >&2; return 1; }
  elif (( ASSUME_YES )); then
    echo "--yes is only allowed in the uninstall sandbox" >&2; return 2
  fi
  if [[ -z $PREFIX && ${EUID} -ne 0 ]]; then
    exec sudo -- "$0" "$@"
  fi

  # Same maintenance lock as install/update: uninstall must not run
  # while an update/install/transfer is swapping state underneath it.
  if [[ ${MOORY_MAINTENANCE_LOCK_HELD:-} != 1 ]]; then
    command -v flock >/dev/null 2>&1 || {
      echo "flock is required; no changes made" >&2; return 1; }
    local lock=${MOORY_MAINTENANCE_LOCK:-}
    if [[ -z $lock ]]; then
      # Sandbox: do not create /var/lib/moory just to lock, or a
      # second uninstall would find (and remove) only that directory.
      if [[ -n $PREFIX && ! -d $PREFIX/var/lib/moory ]]; then
        lock=$PREFIX/.moory-maintenance.lock
      else
        lock=$PREFIX/var/lib/moory/maintenance.lock
      fi
    fi
    local lock_dir=${lock%/*}
    [[ $lock_dir != "$lock" && ! -L $lock_dir ]] || {
      echo "Unsafe Moory maintenance lock path: $lock" >&2; return 1; }
    if [[ ! -d $lock_dir ]]; then
      if [[ -z $PREFIX && $EUID -eq 0 ]]; then
        install -d -o root -g root -m 700 "$lock_dir"
      else
        mkdir -p "$lock_dir"
      fi
    fi
    exec 9>"$lock"
    flock -n 9 || {
      echo "Another Moory install, update or transfer is already running." >&2
      return 1; }
    export MOORY_MAINTENANCE_LOCK_HELD=1
  fi

  local RESET='\033[0m' BOLD='\033[1m' RED='\033[38;5;203m'
  local YELLOW='\033[38;5;220m' GREEN='\033[38;5;82m'
  if [[ ! -t 1 || -n ${NO_COLOR:-} ]]; then
    RESET=''; BOLD=''; RED=''; YELLOW=''; GREEN=''
  fi

  # Read install settings WITHOUT sourcing the file (never execute
  # config during a destructive operation).
  local INSTALL_CONFIG="$PREFIX/etc/moory/install.env"
  config_value() {
    [[ -r $INSTALL_CONFIG ]] || return 0
    sed -n "s/^$1=//p" "$INSTALL_CONFIG" | tail -n 1
  }
  local ROOT DOMAIN HTTPS_PORT LAB_DOMAIN=''
  ROOT=$(config_value MOORY_ROOT); ROOT=${ROOT:-/srv/moory}
  DOMAIN=$(config_value MOORY_DOMAIN)
  HTTPS_PORT=$(config_value MOORY_HTTPS_PORT)
  if [[ -r $PREFIX/etc/systemd/system/moory-lab-mcp.service ]]; then
    LAB_DOMAIN=$(sed -n 's/^ExecStart=.* --public-domain //p' \
      "$PREFIX/etc/systemd/system/moory-lab-mcp.service" | tail -n 1)
  fi

  [[ $ROOT =~ ^/srv/[A-Za-z0-9][A-Za-z0-9._-]{1,63}$ ]] || {
    echo "Unsafe Moory root: $ROOT" >&2; return 1; }
  [[ $ROOT != /srv/dv-dev ]] || { echo "Refusing to touch /srv/dv-dev" >&2; return 1; }

  local UNITS=(
    moory.service moory-fetch.timer moory-fetch.service
    moory-test-broker.service moory-tests.slice
    moory-update-recovery.service moory-update-recovery-health.service
    moory-lab-mcp.service moory-lab-gateway.service
    moory-transfer-cert.timer moory-transfer-cert.service
  )
  # Every fixed path Moory owns. $ROOT (data, repos, state, tokens,
  # audit log, test venvs) and the source checkout are added below.
  local PATHS=(
    /opt/moory /opt/moory-lab
    /etc/moory /etc/moory-lab
    /var/lib/moory /var/lib/moory-lab /var/lib/moory-test-broker /var/lib/moory-test-jobs
    /var/log/moory
    /run/moory-test-broker
    /run/lock/moory-lab-caddy.lock /run/lock/moory-test-execution.lock
    /usr/local/lib/moory
    /usr/local/bin/moory /usr/local/bin/moory-setup
    /usr/local/bin/moory-configure-caddy
    /etc/caddy/conf.d/moory.caddy
    /etc/systemd/system/caddy.service.d/moory.conf
    /etc/cron.d/moory /etc/cron.d/moory-fetch
  )
  local unit
  for unit in "${UNITS[@]}"; do
    PATHS+=("/etc/systemd/system/$unit" "/etc/systemd/system/$unit.d")
  done
  PATHS+=("/etc/systemd/system/moory-tests.slice.d")
  # Moory-named backups/temp leftovers in /root and staging dirs.
  local glob_path
  shopt -s nullglob
  for glob_path in "$PREFIX"/root/moory-backup-*.tar.gz \
      "$PREFIX"/root/moory-endpoint-backup.* \
      "$PREFIX"/root/moory-lab-caddy-backup.* \
      "$PREFIX"/root/moory-restore.* \
      "$PREFIX"/root/moory-update-backup.* \
      "$PREFIX"/opt/.moory-lab-stage.* \
      "$PREFIX"/etc/caddy/.moory-lab-candidate.* \
      "$PREFIX"/etc/caddy/.moory-lab-restore.*; do
    PATHS+=("${glob_path#"$PREFIX"}")
  done
  shopt -u nullglob

  local PRESENT=() p
  [[ -e $PREFIX$ROOT || -L $PREFIX$ROOT ]] && PRESENT+=("$ROOT")
  for p in "${PATHS[@]}"; do
    [[ -e $PREFIX$p || -L $PREFIX$p ]] && PRESENT+=("$p")
  done
  local USERS=(moory moory-lab-api moory-lab-gw)
  local GROUP_NAMES=(moory moory-lab)
  local user group users_present=()
  for user in "${USERS[@]}"; do
    id "$user" >/dev/null 2>&1 && users_present+=("$user")
  done

  printf "${RED}${BOLD}FULL MOORY UNINSTALL${RESET}\n\n"
  if (( ${#PRESENT[@]} == 0 && ${#users_present[@]} == 0 )); then
    printf "${GREEN}Moory is not installed here. Nothing to remove.${RESET}\n"
    return 0
  fi
  printf "${YELLOW}${BOLD}WARNING:${RESET} this permanently deletes:\n"
  printf "  • All Moory services, the lab, and the test broker\n"
  printf "  • Configuration, tokens, state, logs and Moory backups\n"
  printf "  • Every local project clone under %s/repos\n" "$ROOT"
  printf "  • Any local change or commit that was not pushed\n"
  printf "GitHub repositories themselves are NOT deleted.\n"
  printf "Caddy, system packages, firewall rules, Xray and /srv/dv-dev stay.\n\n"
  printf "${BOLD}Found on this server:${RESET}\n"
  for p in "${PRESENT[@]}"; do printf "  - %s\n" "$p"; done
  for user in "${users_present[@]}"; do printf "  - user %s\n" "$user"; done
  printf "\n"

  if [[ -r $PREFIX$ROOT/config/projects.json ]]; then
    printf "${BOLD}Registered local projects:${RESET}\n"
    python3 - "$PREFIX$ROOT/config/projects.json" <<'PY'
import json, sys
try:
    projects = json.loads(open(sys.argv[1]).read())
except Exception:
    projects = {}
if not isinstance(projects, dict) or not projects:
    print("  (none)")
else:
    for name, config in sorted(projects.items()):
        path = config.get("path", "unknown path") if isinstance(config, dict) else "?"
        print(f"  - {name}: {path}")
PY
    printf "\n"
  fi

  local RISK=0 repo_dir ahead
  if [[ -d $PREFIX$ROOT/repos ]]; then
    while IFS= read -r -d '' repo_dir; do
      if [[ -n $(git -C "$repo_dir" status --porcelain 2>/dev/null || true) ]]; then
        printf "${RED}Uncommitted changes:${RESET} %s\n" "${repo_dir#"$PREFIX"}"
        RISK=1
      fi
      if git -C "$repo_dir" rev-parse --abbrev-ref '@{upstream}' >/dev/null 2>&1; then
        ahead=$(git -C "$repo_dir" rev-list --count '@{upstream}..HEAD' 2>/dev/null || echo 0)
        if [[ $ahead =~ ^[0-9]+$ ]] && (( ahead > 0 )); then
          printf "${RED}Unpushed commits (%s):${RESET} %s\n" "$ahead" "${repo_dir#"$PREFIX"}"
          RISK=1
        fi
      fi
    done < <(find "$PREFIX$ROOT/repos" -mindepth 2 -maxdepth 2 -type d -name .git -printf '%h\0' 2>/dev/null)
  fi
  if (( RISK )); then
    printf "\n${RED}${BOLD}UNSYNCED LOCAL WORK WAS DETECTED AND WILL BE LOST.${RESET}\n"
  fi

  if (( ! ASSUME_YES )); then
    local CONFIRMATION=''
    printf "\nType ${BOLD}YES${RESET} in uppercase to permanently remove Moory: "
    read -r CONFIRMATION || true
    if [[ $CONFIRMATION != YES ]]; then
      printf "${GREEN}Uninstall cancelled. Nothing was deleted.${RESET}\n"
      return 0
    fi
  fi

  local REMOVED=() KEPT=() FAILED=()

  # 1. Stop/disable every unit first (timers before services), kill
  #    transient test units and a leftover transfer daemon, then
  #    daemon-reload + reset-failed so no ghost unit remains.
  if command -v systemctl >/dev/null 2>&1; then
    for unit in "${UNITS[@]}"; do
      systemctl disable --now "$unit" >/dev/null 2>&1 || true
    done
    systemctl stop 'moory-test-*.service' >/dev/null 2>&1 || true
  fi
  if command -v pkill >/dev/null 2>&1; then
    pkill -f '/usr/local/lib/moory/transfer.py serve' >/dev/null 2>&1 || true
    pkill -f '/opt/moory-lab/app/' >/dev/null 2>&1 || true
  fi

  # 2. Caddy: drop the lab block from the shared Caddyfile (exact
  #    managed markers only), validate, and only then reload. A
  #    validation failure restores the file and is reported, never
  #    breaking other sites. The import line is removed only when no
  #    other conf.d site remains.
  local CADDYFILE="$PREFIX/etc/caddy/Caddyfile"
  if [[ -f $CADDYFILE && ! -L $CADDYFILE ]] \
      && grep -q '# BEGIN MOORY LAB' "$CADDYFILE"; then
    local backup candidate
    backup=$(mktemp); candidate=$(mktemp)
    cp -p "$CADDYFILE" "$backup"
    python3 - "$CADDYFILE" "$candidate" <<'PY'
import sys
src = open(sys.argv[1]).read().splitlines(keepends=True)
out, skipping = [], False
for line in src:
    if line.startswith("# BEGIN MOORY LAB"):
        skipping = True
        continue
    if skipping and line.startswith("# END MOORY LAB"):
        skipping = False
        continue
    if not skipping:
        out.append(line)
open(sys.argv[2], "w").write("".join(out))
PY
    if command -v caddy >/dev/null 2>&1 \
        && ! caddy validate --config "$candidate" --adapter caddyfile >/dev/null 2>&1; then
      FAILED+=("lab block in /etc/caddy/Caddyfile (validation failed, file unchanged)")
    else
      chmod --reference="$CADDYFILE" "$candidate" 2>/dev/null || true
      mv -f -- "$candidate" "$CADDYFILE"
      REMOVED+=("lab block in /etc/caddy/Caddyfile")
    fi
    rm -f "$backup" "$candidate"
  fi

  # 3. Remove every owned path. A symlink is unlinked itself; its
  #    target is never followed. --one-file-system keeps a mounted
  #    filesystem inside a tree from being emptied.
  remove_path() {
    local target="$PREFIX$1"
    [[ -e $target || -L $target ]] || return 0
    if [[ -L $target || ! -d $target ]]; then
      rm -f -- "$target"
    else
      rm -rf --one-file-system -- "$target"
    fi
    if [[ -e $target || -L $target ]]; then
      FAILED+=("$1")
    else
      REMOVED+=("$1")
    fi
  }
  for p in "${PATHS[@]}"; do remove_path "$p"; done
  remove_path "$ROOT"
  # Empty parent dirs Moory created for drop-ins/imports.
  rmdir "$PREFIX/etc/systemd/system/caddy.service.d" 2>/dev/null || true
  if [[ -d $PREFIX/etc/caddy/conf.d ]] \
      && [[ -z $(ls -A "$PREFIX/etc/caddy/conf.d" 2>/dev/null) ]]; then
    rmdir "$PREFIX/etc/caddy/conf.d" 2>/dev/null || true
    if [[ -f $CADDYFILE ]] && grep -Fqx 'import /etc/caddy/conf.d/*.caddy' "$CADDYFILE"; then
      local tmp_caddy
      tmp_caddy=$(mktemp)
      grep -Fvx 'import /etc/caddy/conf.d/*.caddy' "$CADDYFILE" > "$tmp_caddy" || true
      if command -v caddy >/dev/null 2>&1 \
          && ! caddy validate --config "$tmp_caddy" --adapter caddyfile >/dev/null 2>&1; then
        FAILED+=("import line in /etc/caddy/Caddyfile (validation failed, file unchanged)")
      else
        chmod --reference="$CADDYFILE" "$tmp_caddy" 2>/dev/null || true
        mv -f -- "$tmp_caddy" "$CADDYFILE"
        REMOVED+=("import line in /etc/caddy/Caddyfile")
      fi
      rm -f "$tmp_caddy"
    fi
  fi

  # 4. Certificates for exactly the Moory/lab domains (Caddy storage
  #    layout: .../certificates/<issuer>/<domain>/). Nothing else in
  #    Caddy storage is touched.
  local cert_root="$PREFIX/var/lib/caddy/.local/share/caddy/certificates"
  local domain cert_dir
  for domain in "$DOMAIN" "$LAB_DOMAIN"; do
    [[ $domain =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && $domain == *.* ]] || continue
    shopt -s nullglob
    for cert_dir in "$cert_root"/*/"$domain"; do
      if [[ -d $cert_dir && ! -L $cert_dir ]]; then
        rm -rf --one-file-system -- "$cert_dir"
        REMOVED+=("Caddy certificate for $domain")
      fi
    done
    shopt -u nullglob
  done

  # 5. Reload systemd + Caddy so removal takes effect now.
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    for unit in "${UNITS[@]}"; do
      systemctl reset-failed "$unit" >/dev/null 2>&1 || true
    done
    if [[ -f $CADDYFILE ]] && command -v caddy >/dev/null 2>&1 \
        && caddy validate --config "$CADDYFILE" --adapter caddyfile >/dev/null 2>&1; then
      systemctl reload caddy >/dev/null 2>&1 \
        || KEPT+=("Caddy not reloaded (not running?); config on disk is already clean")
    elif [[ -f $CADDYFILE ]]; then
      KEPT+=("Caddy not reloaded: remaining Caddyfile does not validate (not a Moory site)")
    fi
  fi

  # 6. Root crontab lines that invoke Moory paths (Moory installs no
  #    cron itself; this only cleans hand-added entries).
  if [[ -z $PREFIX ]] && command -v crontab >/dev/null 2>&1; then
    local cron_tmp
    cron_tmp=$(mktemp)
    if crontab -l > "$cron_tmp" 2>/dev/null \
        && grep -Eq '/usr/local/(bin/moory|lib/moory)/|/opt/moory/' "$cron_tmp"; then
      grep -Ev '/usr/local/(bin/moory|lib/moory)/|/opt/moory/' "$cron_tmp" > "$cron_tmp.new" || true
      if [[ -s $cron_tmp.new ]]; then
        crontab "$cron_tmp.new" && REMOVED+=("Moory lines in root crontab")
      else
        crontab -r 2>/dev/null && REMOVED+=("root crontab (only Moory lines)")
      fi
      rm -f "$cron_tmp.new"
    fi
    rm -f "$cron_tmp"
  fi

  # 7. Users and groups last, after their files and processes are gone.
  for user in "${USERS[@]}"; do
    if id "$user" >/dev/null 2>&1; then
      if userdel "$user" >/dev/null 2>&1; then
        REMOVED+=("user $user")
      else
        FAILED+=("user $user (still in use?)")
      fi
    fi
  done
  for group in "${GROUP_NAMES[@]}"; do
    if getent group "$group" >/dev/null 2>&1; then
      if groupdel "$group" >/dev/null 2>&1; then
        REMOVED+=("group $group")
      else
        FAILED+=("group $group (not empty?)")
      fi
    fi
  done

  # Shared things that intentionally remain, with the reason.
  KEPT+=("Caddy itself and other sites (shared software)")
  KEPT+=("system packages such as caddy/age/python3 (shared software)")
  KEPT+=("firewall rules for ports 80/${HTTPS_PORT:-443} (may serve other software; close manually if unused)")
  KEPT+=("system journal entries (shared log; cannot be purged per-service)")
  KEPT+=("/srv/dv-dev and unrelated services such as Xray (not Moory)")
  shopt -s nullglob
  local leftover
  for leftover in "$PREFIX"/etc/caddy/Caddyfile.backup-*; do
    KEPT+=("${leftover#"$PREFIX"} (generic name; delete manually if it was Moory's)")
  done
  shopt -u nullglob

  printf "\n${BOLD}Removed:${RESET}\n"
  if (( ${#REMOVED[@]} )); then
    for p in "${REMOVED[@]}"; do printf "  ✔ %s\n" "$p"; done
  else
    printf "  (nothing)\n"
  fi
  printf "\n${BOLD}Kept on purpose:${RESET}\n"
  for p in "${KEPT[@]}"; do printf "  • %s\n" "$p"; done
  if (( ${#FAILED[@]} )); then
    printf "\n${RED}${BOLD}Could NOT remove:${RESET}\n"
    for p in "${FAILED[@]}"; do printf "  ✘ %s\n" "$p"; done
    printf "\nMoory uninstall is INCOMPLETE. Fix the items above and run it again (safe to re-run).\n"
    return 1
  fi
  printf "\n${GREEN}${BOLD}Moory was fully removed from this server.${RESET}\n"
  printf "GitHub repositories were not deleted.\n"
  return 0
}

main "$@"
