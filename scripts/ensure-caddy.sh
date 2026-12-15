#!/usr/bin/env bash
# Install Caddy from the distribution archive when it provides one
# (Ubuntu 24.04, Debian 12/13). Ubuntu 22.04 has no Caddy package, so
# there -- and only there -- fall back to Caddy's official signed APT
# repository (Cloudsmith), exactly as upstream documents.
set -Eeuo pipefail
[[ ${EUID} -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
command -v caddy >/dev/null 2>&1 && exit 0
export DEBIAN_FRONTEND=noninteractive
apt-get update
candidate=$(apt-cache policy caddy 2>/dev/null | sed -n 's/^  Candidate: //p' | head -n 1)
if [[ -n $candidate && $candidate != "(none)" ]]; then
  NEEDRESTART_MODE=l apt-get install --no-upgrade -y caddy
else
  NEEDRESTART_MODE=l apt-get install --no-upgrade -y \
    debian-keyring debian-archive-keyring apt-transport-https curl gnupg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
    | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
    > /etc/apt/sources.list.d/caddy-stable.list
  chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg \
    /etc/apt/sources.list.d/caddy-stable.list
  apt-get update
  NEEDRESTART_MODE=l apt-get install --no-upgrade -y caddy
fi
command -v caddy >/dev/null 2>&1
