#!/usr/bin/env bash
# ============================================================================
#  Dark_Hunter-APT — one-command installer
# ----------------------------------------------------------------------------
#  Sets up the framework and its open-source tool dependencies.
#  Tested on Kali Linux / Debian / Ubuntu. Safe to re-run (idempotent).
#
#  Usage:
#     chmod +x install.sh
#     ./install.sh            # interactive
#     ./install.sh --yes      # assume "yes" (non-interactive, installs apt pkgs)
#     ./install.sh --no-apt   # skip system package install (Python venv only)
# ============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

ASSUME_YES=0
DO_APT=1
for a in "$@"; do
  case "$a" in
    --yes|-y) ASSUME_YES=1 ;;
    --no-apt) DO_APT=0 ;;
    *) echo "Unknown option: $a"; exit 1 ;;
  esac
done

c_green()  { printf "\033[0;32m%s\033[0m\n" "$*"; }
c_yellow() { printf "\033[0;33m%s\033[0m\n" "$*"; }
c_red()    { printf "\033[0;31m%s\033[0m\n" "$*"; }
ask() { # ask "question" -> returns 0 for yes
  [ "$ASSUME_YES" = "1" ] && return 0
  read -r -p "$1 [Y/n] " ans; [[ -z "$ans" || "$ans" =~ ^[Yy] ]];
}

cat <<'EOF'
  ====================================================================
    Dark_Hunter-APT installer
    Automated Penetration Testing Framework (authorized use only)
  ====================================================================
EOF

# --- 1. OS / system tools --------------------------------------------------
APT_TOOLS=(nmap nikto whatweb wfuzz metasploit-framework exploitdb zaproxy python3 python3-venv python3-pip)
OPTIONAL_TOOLS=(gvm)   # OpenVAS/Greenbone — large; installed only on request

if [ "$DO_APT" = "1" ]; then
  if command -v apt-get >/dev/null 2>&1; then
    MISSING=()
    for t in nmap nikto whatweb wfuzz msfconsole zaproxy searchsploit; do
      command -v "$t" >/dev/null 2>&1 || MISSING+=("$t")
    done
    if [ "${#MISSING[@]}" -gt 0 ]; then
      c_yellow "Missing tools detected: ${MISSING[*]}"
      if ask "Install required system packages via apt (needs sudo)?"; then
        sudo apt-get update
        sudo apt-get install -y "${APT_TOOLS[@]}"
      else
        c_yellow "Skipping apt install — some features may be unavailable."
      fi
    else
      c_green "All core system tools already present."
    fi
    if ask "Also install OpenVAS/Greenbone (gvm) for full vuln scanning? (large download)"; then
      sudo apt-get install -y gvm && c_yellow "Now run: sudo gvm-setup  (then: sudo gvm-check-setup)"
    fi
  else
    c_yellow "apt-get not found — install nmap/nikto/whatweb/wfuzz/metasploit/zaproxy with your package manager."
  fi
fi

# --- 2. Python virtual environment ----------------------------------------
c_green "[*] Creating Python virtual environment (.venv) ..."
python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install --upgrade pip >/dev/null
c_green "[*] Installing Python dependencies ..."
pip install -r requirements.txt

# --- 3. Make launcher + permissions ---------------------------------------
chmod +x dark_hunter.py 2>/dev/null || true
mkdir -p logs/audit logs/consent logs/raw reports

cat > dark-hunter <<EOF
#!/usr/bin/env bash
# convenience launcher: activates the venv and runs the CLI
cd "$HERE"
source .venv/bin/activate
exec python dark_hunter.py "\$@"
EOF
chmod +x dark-hunter

# --- 4. Create your administrator account (username + password) -----------
c_green ""
c_green "[*] Account setup — create the login you will use to run the framework."
if [ -f config/users.json ]; then
  c_yellow "An account store already exists (config/users.json) — leaving it untouched."
  c_yellow "   Change a password later:  ./dark-hunter user passwd <name>"
  c_yellow "   Or start fresh:           rm config/users.json && ./dark-hunter init"
elif ask "Set up your admin username & password now?"; then
  if [ "$ASSUME_YES" = "1" ]; then
    # Non-interactive install: seed from env vars if provided, else defer.
    if [ -n "${DH_USER:-}" ] && [ -n "${DH_NEW_PASSWORD:-}" ]; then
      python dark_hunter.py init --user "$DH_USER" \
        && c_green "   ✓ admin '$DH_USER' created." \
        || c_yellow "   admin setup failed — run ./dark-hunter init later."
    else
      c_yellow "   Non-interactive mode: export DH_USER and DH_NEW_PASSWORD to auto-create"
      c_yellow "   the admin, or run  ./dark-hunter init  later."
    fi
  else
    # Interactive: `init` prompts for the username and a strong password.
    python dark_hunter.py init || c_yellow "   admin setup skipped — run ./dark-hunter init later."
  fi
else
  c_yellow "   Skipped. Create it any time with:  ./dark-hunter init"
fi

# --- 5. Done ---------------------------------------------------------------
c_green ""
c_green "==================== Installation complete ===================="
echo "Next steps:"
echo "  1) Check your tools:             ./dark-hunter doctor"
echo "  2) Record authorization:         ./dark-hunter consent create"
echo "  3) Run an assessment:            ./dark-hunter scan <target>"
echo "  (If you skipped account setup:   ./dark-hunter init  — set your username & password)"
echo
c_yellow "LEGAL: only test systems you own or are explicitly authorized to test."
./dark-hunter doctor || true
