#!/usr/bin/env bash
set -euo pipefail

REPO="${MICRO_ORCH_REPO:-ND-official/micro-orch}"
VERSION="${MICRO_ORCH_VERSION:-latest}"
INSTALL_DIR="/usr/local/bin"
SERVICE_USER="micro-orch"
DATA_DIR="/var/lib/micro-orch"

echo "=========================================="
echo "     Micro-Orch 1-Command Installer       "
echo "=========================================="

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Error: Micro-Orch installer supports Linux hosts."
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH"
    exit 1
    ;;
esac

# 1. Detect RAM and offer 2 GB Swap on low-RAM VPS (safely skipped on restricted containers)
TOTAL_RAM_MB="$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
echo "Detected Linux ($GOARCH) — RAM: ${TOTAL_RAM_MB} MB"

if [[ "$TOTAL_RAM_MB" -gt 0 && "$TOTAL_RAM_MB" -le 2150 ]]; then
  if ! swapon --show | grep -q '/swapfile'; then
    read -r -p "RAM is <= 2 GB. Create a 2 GB /swapfile for stability? [Y/n]: " MAKE_SWAP < /dev/tty || MAKE_SWAP="n"
    if [[ ! "$MAKE_SWAP" =~ ^[Nn]$ ]]; then
      if sudo fallocate -l 2G /swapfile 2>/dev/null && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile; then
        echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
        echo "2 GB Swap activated."
      else
        echo "Notice: Container/VPS denied swap creation — continuing safely without swap."
      fi
    fi
  fi
fi

# 2. Install standalone uv binary for isolated Python environments
if ! command -v uv >/dev/null 2>&1; then
  echo "Installing uv Python environment manager..."
  curl -LsSf https://astral.sh/uv/install.sh | sh
  if [[ -x "$HOME/.local/bin/uv" ]]; then
    sudo cp "$HOME/.local/bin/uv" "${INSTALL_DIR}/uv"
    sudo chmod 755 "${INSTALL_DIR}/uv"
  fi
fi

# 3. Download Micro-Orch static Go binary
if [[ "$VERSION" == "latest" ]]; then
  BIN_URL="https://github.com/${REPO}/releases/latest/download/micro-orch-linux-${GOARCH}"
else
  BIN_URL="https://github.com/${REPO}/releases/download/${VERSION}/micro-orch-linux-${GOARCH}"
fi

echo "Downloading micro-orch (${GOARCH})..."
TMP_BIN="$(mktemp)"
curl -fsSL "$BIN_URL" -o "$TMP_BIN"
sudo install -m 755 "$TMP_BIN" "${INSTALL_DIR}/micro-orch"
rm -f "$TMP_BIN"

# 4. Create dedicated non-root system user & workspace directory
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  sudo useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi
sudo mkdir -p "$DATA_DIR"
sudo chown -R "${SERVICE_USER}:${SERVICE_USER}" "$DATA_DIR"
sudo chmod 700 "$DATA_DIR"

# 5. Run interactive setup wizard as micro-orch user
sudo -u "$SERVICE_USER" "${INSTALL_DIR}/micro-orch" --data-dir "$DATA_DIR" --init < /dev/tty

# 6. Install resilient systemd unit (OOMScoreAdjust=-500, Delegate=yes, Restart=always)
sudo tee /etc/systemd/system/micro-orch.service >/dev/null <<EOF
[Unit]
Description=Micro-Orch Python Script Orchestrator
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${DATA_DIR}
ExecStart=${INSTALL_DIR}/micro-orch --data-dir ${DATA_DIR} --listen 127.0.0.1:8443
Restart=always
RestartSec=3
OOMScoreAdjust=-500
Delegate=yes
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now micro-orch.service

echo ""
echo "=========================================="
echo "   Micro-Orch is now running (systemd)!   "
echo "=========================================="
echo "Local Dashboard : http://127.0.0.1:8443"
echo "SSH Tunnel      : ssh -L 8443:127.0.0.1:8443 $(whoami)@<your-server-ip>"
echo "Service Status  : sudo systemctl status micro-orch"
