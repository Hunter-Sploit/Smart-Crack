#!/usr/bin/env bash
# SmartCrack Wrapper Script - runs directly using .venv
set -e
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"

if [ -f "$DIR/.venv/bin/smartcrack" ]; then
    "$DIR/.venv/bin/smartcrack" "$@"
else
    echo "[!] SmartCrack entry point not found. Running installer first..."
    bash "$DIR/install.sh"
    "$DIR/.venv/bin/smartcrack" "$@"
fi
