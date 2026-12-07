#!/bin/sh
set -eu
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl stop serverhub-agent.service || true
  systemctl disable serverhub-agent.service || true
fi
