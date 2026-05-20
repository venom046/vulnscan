#!/bin/bash
# VulnScan Setup Script for Kali Linux
# Run as: bash setup.sh

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}"
echo "  ██╗   ██╗██╗   ██╗██╗     ███╗   ██╗███████╗ ██████╗ █████╗ ███╗"
echo "  ██║   ██║██║   ██║██║     ████╗  ██║██╔════╝██╔════╝██╔══██╗████╗"
echo "  ██║   ██║██║   ██║██║     ██╔██╗ ██║███████╗██║     ███████║██╔██╗"
echo "  Setup Script — Kali Linux Edition"
echo -e "${NC}"

# ── Check Python 3 ──────────────────────────────────────────────
echo -e "${CYAN}[1/5] Checking Python 3...${NC}"
if ! command -v python3 &>/dev/null; then
    echo -e "${RED}[!] Python 3 not found. Installing...${NC}"
    sudo apt-get update -qq && sudo apt-get install -y python3
fi
PYTHON_VER=$(python3 --version)
echo -e "${GREEN}[✔] $PYTHON_VER${NC}"

# ── Check pip ──────────────────────────────────────────────────
echo -e "${CYAN}[2/5] Checking pip...${NC}"
if ! command -v pip3 &>/dev/null; then
    echo -e "${YELLOW}[~] Installing pip3...${NC}"
    sudo apt-get install -y python3-pip -qq
fi
echo -e "${GREEN}[✔] pip3 available${NC}"

# ── Optional: install paramiko for SSH checks ──────────────────
echo -e "${CYAN}[3/5] Installing optional dependencies...${NC}"
pip3 install paramiko --quiet --break-system-packages 2>/dev/null && \
    echo -e "${GREEN}[✔] paramiko installed (SSH credential checks enabled)${NC}" || \
    echo -e "${YELLOW}[~] paramiko not installed — SSH checks disabled (optional)${NC}"

# ── Make executable ────────────────────────────────────────────
echo -e "${CYAN}[4/5] Setting permissions...${NC}"
chmod +x vulnscan.py
echo -e "${GREEN}[✔] vulnscan.py is executable${NC}"

# ── Create global alias ────────────────────────────────────────
echo -e "${CYAN}[5/5] Creating system-wide alias...${NC}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Add to ~/.bashrc if not already present
if ! grep -q "alias vulnscan=" ~/.bashrc 2>/dev/null; then
    echo "alias vulnscan='python3 ${SCRIPT_DIR}/vulnscan.py'" >> ~/.bashrc
    echo -e "${GREEN}[✔] Alias added to ~/.bashrc${NC}"
else
    echo -e "${YELLOW}[~] Alias already exists in ~/.bashrc${NC}"
fi

# Also create /usr/local/bin/vulnscan wrapper
cat > /tmp/vulnscan_wrapper << EOF
#!/bin/bash
python3 ${SCRIPT_DIR}/vulnscan.py "\$@"
EOF
sudo mv /tmp/vulnscan_wrapper /usr/local/bin/vulnscan
sudo chmod +x /usr/local/bin/vulnscan
echo -e "${GREEN}[✔] System command: vulnscan (available globally)${NC}"

echo ""
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}  VulnScan installed successfully!${NC}"
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo -e "  Usage examples:"
echo -e "  ${CYAN}vulnscan 192.168.1.1${NC}"
echo -e "  ${CYAN}vulnscan example.com -p 1-65535 -t 200${NC}"
echo -e "  ${CYAN}vulnscan 10.0.0.1 -o report.json${NC}"
echo -e "  ${CYAN}vulnscan target.com --skip-creds -v${NC}"
echo ""
echo -e "  ${YELLOW}⚠  Use only on systems you own or have explicit permission to test.${NC}"
echo ""
echo -e "  Reload your shell:  ${CYAN}source ~/.bashrc${NC}"
echo ""
