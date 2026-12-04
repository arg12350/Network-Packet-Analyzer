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

if [[ -x ".venv/bin/python" ]]; then
    exec .venv/bin/python -m streamlit run app.py "$@"
else
    exec python3 -m streamlit run app.py "$@"
fi

