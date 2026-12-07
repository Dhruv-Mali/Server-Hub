#!/bin/sh
set -eu
mkdir -p /etc/serverhub-agent /var/lib/serverhub-agent
chmod 700 /etc/serverhub-agent /var/lib/serverhub-agent
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
  if [ -f /etc/serverhub-agent/config.json ]; then
    systemctl enable --now serverhub-agent.service || true
  fi
fi
