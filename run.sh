#!/usr/bin/env bash
# pikascan wrapper — activates venv and runs pikascan.py
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Ensure venv exists
if [[ ! -d "$SCRIPT_DIR/venv" ]]; then
    echo "[-] Venv not found. Run: bash install.sh"
    exit 1
fi

# Activate venv so Python CLI tools (wafw00f, wapiti3, …) are on PATH
source "$SCRIPT_DIR/venv/bin/activate"

# Pass all arguments through to pikascan
"$SCRIPT_DIR/venv/bin/python" "$SCRIPT_DIR/pikascan.py" "$@"
