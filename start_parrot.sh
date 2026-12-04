#!/usr/bin/env bash
set -euo pipefail

CURRENT_USER="$(id -un)"
if [[ -z "${NETSCOPE_SG_ACTIVE:-}" ]] && [[ "$(id -u)" -ne 0 ]] \
    && id -nG "$CURRENT_USER" 2>/dev/null | tr ' ' '\n' | grep -qx "wireshark" \
    && ! id -nG 2>/dev/null | tr ' ' '\n' | grep -qx "wireshark"; then
    if command -v sg >/dev/null 2>&1; then
        echo "[i] Activating 'wireshark' group for this session..."
        export NETSCOPE_SG_ACTIVE=1
        SCRIPT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
        printf -v CMD '%q ' "$SCRIPT_PATH" "$@"
        exec sg wireshark -c "$CMD"
    fi
fi

cd "$(dirname "${BASH_SOURCE[0]}")"

echo
echo "============================================================"
echo "  Network Packet Monitoring and Analysis System"
echo "============================================================"
echo

if [[ ! -x ".venv/bin/python" ]]; then
    if ! command -v python3 >/dev/null 2>&1; then
        echo "[!] python3 not found. Run: sudo apt update && sudo apt install -y python3 python3-venv"
        exit 1
    fi
    echo "[1/3] Creating Python virtual environment (.venv)..."
    if ! python3 -m venv .venv; then
        echo "[!] Failed to create .venv. On Parrot OS / Debian, install python3-venv:"
        echo "    sudo apt update && sudo apt install -y python3-venv"
        exit 1
    fi
else
    echo "[1/3] Existing Python virtual environment found."
fi

if [[ ! -f ".venv/dependencies_installed" ]]; then
    echo "[2/3] Installing required Python packages into .venv..."
    .venv/bin/python -m pip install --upgrade pip
    .venv/bin/python -m pip install -r requirements.txt
    printf 'ready\n' > .venv/dependencies_installed
else
    echo "[2/3] Project packages are already installed."
fi

if ! command -v tshark >/dev/null 2>&1; then
    echo
    echo "[!] Warning: 'tshark' was not found on PATH."
    echo "    Install it with: sudo apt update && sudo apt install -y tshark"
    echo "    (Offline UI will still open, but live capture and decoding require TShark.)"
elif [[ "$(id -u)" -ne 0 ]] && ! id -nG | tr ' ' '\n' | grep -qx "wireshark"; then
    echo
    echo "[!] Note: '$CURRENT_USER' does not have the 'wireshark' group active in this session."
    echo "    For live capture without root, run ./setup_parrot.sh (or log out and log back in)."
fi

echo
echo "[3/3] Starting dashboard at http://127.0.0.1:8501 ..."
echo "      Press Ctrl+C to stop the application."
echo

exec .venv/bin/python -m streamlit run app.py "$@"

