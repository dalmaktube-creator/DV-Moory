#!/usr/bin/env bash
set -Eeuo pipefail
REPO_URL=https://github.com/dalmaktube-creator/DV-Moory.git
INSTALL_DIR=/opt/moory
[[ ${EUID} -eq 0 ]] || { echo "Run this installer with sudo." >&2; exit 1; }
[[ -r /etc/os-release ]] || { echo "Ubuntu version could not be detected." >&2; exit 1; }
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04 ]] || { echo "Moory currently supports Ubuntu 24.04 only." >&2; exit 1; }

die() { echo "$*" >&2; exit 1; }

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

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y git ca-certificates age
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
if [[ -n $REF ]]; then
  HEAD_COMMIT=$(git -C "$INSTALL_DIR" rev-parse --verify HEAD)
  if [[ $REF =~ ^[0-9a-f]{40}$ && $HEAD_COMMIT != "$REF" ]]; then
    die "Checkout is at $HEAD_COMMIT, not the pinned commit $REF"
  fi
  export MOORY_SOURCE_REF="$REF"
  printf 'Installing pinned Moory source: ref=%s commit=%s\n' "$REF" "$HEAD_COMMIT"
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
