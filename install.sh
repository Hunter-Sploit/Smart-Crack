#!/usr/bin/env bash
# SmartCrack Linux installer
set -e
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

echo "=========================================="
echo "       SmartCrack Installer"
echo "=========================================="

# 1. Check Python
PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
else
    echo "[!] Error: Python 3 is not installed or not in PATH."
    echo "    Please install Python 3.10 or higher and rerun this script."
    exit 1
fi

if ! "$PYTHON_BIN" -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    echo "[!] SmartCrack requires Python 3.10 or higher."
    exit 1
fi
PY_VERSION=$("$PYTHON_BIN" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo "[+] Detected Python: $PYTHON_BIN (version $PY_VERSION)"

# 2. Setup Virtual Environment
if [ ! -d ".venv" ]; then
    echo "[+] Creating virtual environment in .venv/ ..."
    if ! "$PYTHON_BIN" -m venv .venv; then
        echo "[!] Could not create .venv. On Debian-based Linux, check that python3-venv is installed."
        exit 1
    fi
else
    echo "[+] Virtual environment .venv/ already exists."
fi

# Install the project and its declared dependencies in one step.
echo "[+] Installing SmartCrack and its dependencies..."
.venv/bin/python -m pip install -e . --quiet

echo "[+] SmartCrack CLI installed successfully into .venv!"

# 4. Check system cracking tools
echo ""
echo "--- Checking Cracking Tools ---"
if command -v hashcat >/dev/null 2>&1; then
    echo "[✓] hashcat detected: $(command -v hashcat)"
else
    echo "[-] Hashcat is not on PATH. For Ubuntu CPU use, install hashcat and pocl-opencl-icd."
fi

if command -v john >/dev/null 2>&1; then
    echo "[✓] john detected: $(command -v john)"
else
    echo "[-] john (John the Ripper) not detected in PATH."
    echo "    Install John the Ripper Jumbo for John workloads and optional extractors."
fi

echo ""
echo "=========================================="
echo "          Installation Complete!"
echo "=========================================="
echo ""
echo "To get started:"
echo "  1. Activate the environment:"
echo "       source .venv/bin/activate"
echo ""
echo "  2. Run SmartCrack:"
echo "       smartcrack identify '5f4dcc3b5aa765d61d8327deb882cf99'"
echo "       smartcrack doctor"
echo ""
echo "  Or run directly without activating:"
echo "       ./run.sh identify example_hashes.txt"
echo ""
