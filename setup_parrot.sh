#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

echo "============================================================"
echo "  Network Packet Monitoring and Analysis System (Parrot OS)"
echo "============================================================"
echo

if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] python3 was not found. Install it with: sudo apt update && sudo apt install -y python3 python3-venv python3-pip"
    exit 1
fi

MISSING_APT=()
if ! command -v tshark >/dev/null 2>&1; then
    MISSING_APT+=("tshark" "wireshark-common" "libcap2-bin")
fi
if ! python3 -m venv --help >/dev/null 2>&1; then
    MISSING_APT+=("python3-venv")
fi
if ! python3 -m pip --version >/dev/null 2>&1; then
    MISSING_APT+=("python3-pip")
fi

if [[ ${#MISSING_APT[@]} -gt 0 ]]; then
    echo "[1/4] Missing system packages: ${MISSING_APT[*]}"
    if command -v apt-get >/dev/null 2>&1; then
        echo "      Installing via apt-get (sudo required)..."
        sudo apt-get update
        sudo apt-get install -y "${MISSING_APT[@]}"
    else
        echo "[!] apt-get not found. Please install: ${MISSING_APT[*]}"
        exit 1
    fi
else
    echo "[1/4] System dependencies (python3, venv, tshark) are already installed."
fi

CURRENT_USER="$(id -un)"
if [[ "$(id -u)" -ne 0 ]] && command -v tshark >/dev/null 2>&1; then
    DUMPCAP_BIN="$(command -v dumpcap || echo /usr/bin/dumpcap)"
    DUMPCAP_READY=false
    if [[ -u "$DUMPCAP_BIN" ]]; then
        DUMPCAP_READY=true
    elif command -v getcap >/dev/null 2>&1 && getcap "$DUMPCAP_BIN" 2>/dev/null | grep -q "cap_net_raw"; then
        DUMPCAP_READY=true
    fi

    if ! id -nG "$CURRENT_USER" | tr ' ' '\n' | grep -qx "wireshark" || [[ "$DUMPCAP_READY" != true ]]; then
        echo
        echo "[2/4] Configuring non-root packet capture for user '$CURRENT_USER'..."
        read -r -p "Allow non-root users to capture packets via wireshark group? [Y/n] " reply
        reply="${reply:-Y}"
        if [[ "$reply" =~ ^[Yy]$ ]]; then
            if command -v debconf-set-selections >/dev/null 2>&1; then
                echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections
                sudo DEBIAN_FRONTEND=noninteractive dpkg-reconfigure wireshark-common
            else
                sudo dpkg-reconfigure wireshark-common
            fi
            sudo usermod -aG wireshark "$CURRENT_USER"
            if [[ -x "$DUMPCAP_BIN" ]] && command -v setcap >/dev/null 2>&1; then
                if ! getcap "$DUMPCAP_BIN" 2>/dev/null | grep -q "cap_net_raw"; then
                    sudo setcap cap_net_raw,cap_net_admin=eip "$DUMPCAP_BIN" || true
                fi
            fi
            echo "[!] Configured 'wireshark' group capture for '$CURRENT_USER'."
            echo "    './start_parrot.sh' will auto-activate the group, or log out and log back in."
        else
            echo "[!] Skipped wireshark group setup. Live capture may require 'sudo' or manual dumpcap setup."
        fi
    else
        echo "[2/4] User '$CURRENT_USER' and dumpcap are configured for non-root capture."
    fi
else
    echo "[2/4] Skipping group check (running as root or tshark unavailable)."
fi

echo
echo "[3/4] Creating Python virtual environment (.venv)..."
if [[ ! -x ".venv/bin/python" ]]; then
    python3 -m venv .venv
fi

echo "[4/4] Installing Python dependencies into .venv..."
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
printf 'ready\n' > .venv/dependencies_installed

chmod +x setup_parrot.sh start_parrot.sh run_app.sh 2>/dev/null || true

echo
echo "Setup complete! Launch the dashboard with:"
echo "  ./start_parrot.sh"
echo "or:"
echo "  ./run_app.sh"

