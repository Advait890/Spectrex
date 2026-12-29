#!/usr/bin/env bash
set -e

echo "============================================"
echo "  Spectrex — VAPT Reconnaissance Platform"
echo "  Developed by Advait Khatu"
echo "============================================"
echo ""

# Check Python version
if ! command -v python3 &> /dev/null; then
    echo "[ERROR] Python 3 is not installed. Please install Python 3.10 or later."
    exit 1
fi

PY_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo "[+] Found Python $PY_VERSION"

# Create virtual environment
if [ ! -d ".venv" ]; then
    echo "[+] Creating virtual environment..."
    python3 -m venv .venv
else
    echo "[+] Virtual environment already exists."
fi

# Activate
echo "[+] Activating virtual environment..."
source .venv/bin/activate

# Install
echo "[+] Installing Spectrex and dependencies..."
pip install -e . --quiet

# Check for subfinder
echo ""
if command -v subfinder &> /dev/null; then
    echo "[+] subfinder found: $(which subfinder)"
else
    echo "[!] subfinder not found (optional — subdomain enumeration will use other sources)"
    echo "    Install: brew install subfinder  OR  go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
fi

echo ""
echo "============================================"
echo "  Setup complete!"
echo "============================================"
echo ""
echo "  Activate the environment:"
echo "    source .venv/bin/activate"
echo ""
echo "  Run a scan:"
echo "    spectrex scan example.com --report json --report html --report pdf"
echo ""
echo "  Launch the web app:"
echo "    spectrex webapp --port 5000"
echo "    Open http://localhost:5000 (login: admin / admin)"
echo ""
