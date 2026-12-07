#!/bin/sh
set -eu

API_URL=""
INGEST_URL=""
TOKEN=""
CONFIG_PATH="/etc/serverhub-agent/config.json"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --api-url)
      API_URL="$2"
      shift 2
      ;;
    --ingest-url)
      INGEST_URL="$2"
      shift 2
      ;;
    --token)
      TOKEN="$2"
      shift 2
      ;;
    --config)
      CONFIG_PATH="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [ -z "$API_URL" ] || [ -z "$TOKEN" ]; then
  echo "Usage: install-agent.sh --api-url <url> [--ingest-url <url>] --token <one-time-token>" >&2
  exit 1
fi

if [ -z "$INGEST_URL" ]; then
  INGEST_URL="$API_URL"
fi

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
  else
    echo "Root privileges or sudo are required to install serverhub-agent" >&2
    exit 1
  fi
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)
    GOARCH="amd64"
    ;;
  aarch64|arm64)
    GOARCH="arm64"
    ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

fetch_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    echo "Neither curl nor wget is installed" >&2
    exit 1
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

PKG_INSTALLED=0
if [ "$GOARCH" = "amd64" ] && command -v dpkg >/dev/null 2>&1; then
  if fetch_file "${API_URL%/}/agent/artifacts/serverhub-agent.deb" "$TMP_DIR/serverhub-agent.deb"; then
    $SUDO dpkg -i "$TMP_DIR/serverhub-agent.deb"
    PKG_INSTALLED=1
  fi
elif [ "$GOARCH" = "amd64" ] && command -v rpm >/dev/null 2>&1; then
  if fetch_file "${API_URL%/}/agent/artifacts/serverhub-agent.rpm" "$TMP_DIR/serverhub-agent.rpm"; then
    $SUDO rpm -Uvh --replacepkgs "$TMP_DIR/serverhub-agent.rpm"
    PKG_INSTALLED=1
  fi
fi

if [ "$PKG_INSTALLED" -eq 0 ]; then
  fetch_file "${API_URL%/}/agent/artifacts/serverhub-agent-linux-${GOARCH}" "$TMP_DIR/serverhub-agent"
  $SUDO mkdir -p /usr/local/bin /etc/serverhub-agent /var/lib/serverhub-agent /etc/systemd/system
  $SUDO chmod 700 /etc/serverhub-agent /var/lib/serverhub-agent
  $SUDO install -m 0755 "$TMP_DIR/serverhub-agent" /usr/local/bin/serverhub-agent
  if fetch_file "${API_URL%/}/agent/artifacts/serverhub-agent.service" "$TMP_DIR/serverhub-agent.service"; then
    $SUDO install -m 0644 "$TMP_DIR/serverhub-agent.service" /etc/systemd/system/serverhub-agent.service
  fi
fi

$SUDO mkdir -p /etc/serverhub-agent /var/lib/serverhub-agent
$SUDO chmod 700 /etc/serverhub-agent /var/lib/serverhub-agent
fetch_file "${API_URL%/}/agent/ca.crt" "$TMP_DIR/ca.crt"
$SUDO install -m 0644 "$TMP_DIR/ca.crt" /etc/serverhub-agent/ca.crt

$SUDO /usr/local/bin/serverhub-agent enroll \
  --api-url "$API_URL" \
  --ingest-url "$INGEST_URL" \
  --token "$TOKEN" \
  --config "$CONFIG_PATH" \
  --ca-file /etc/serverhub-agent/ca.crt

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable --now serverhub-agent.service
else
  if [ -f /var/run/serverhub-agent.pid ] && kill -0 "$(cat /var/run/serverhub-agent.pid)" 2>/dev/null; then
    $SUDO kill "$(cat /var/run/serverhub-agent.pid)" || true
    sleep 1
  fi
  $SUDO sh -c "nohup /usr/local/bin/serverhub-agent run --config '$CONFIG_PATH' >/var/log/serverhub-agent.log 2>&1 & echo \$! > /var/run/serverhub-agent.pid"
fi

echo "ServerHub agent installed and enrolled successfully."
