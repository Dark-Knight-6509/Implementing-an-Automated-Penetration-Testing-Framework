#!/usr/bin/env bash
###############################################################################
#                                                                             #
#   🦇  Dark_Hunter-APT  —  ONE-CLICK SETUP                                    #
#   Automated Penetration Testing Framework                                   #
#                                                                             #
#   This single file contains EVERYTHING you need:                            #
#     • the full list of requirements (system tools + Python libraries)       #
#     • the installation steps                                                #
#     • the post-install usage guide                                          #
#   Just run it once and the framework is ready.                              #
#                                                                             #
# =========================================================================== #
#  HOW TO RUN (one click)                                                     #
# --------------------------------------------------------------------------- #
#   Option A – terminal (recommended):                                        #
#       chmod +x SETUP.sh                                                     #
#       ./SETUP.sh                                                            #
#                                                                             #
#   Option B – double-click in the Kali file manager:                         #
#       right-click SETUP.sh → Properties → Permissions → "allow executing"   #
#       then double-click → "Run in Terminal".                                #
#                                                                             #
#   Non-interactive (servers / CI):                                           #
#       DH_USER=admin DH_NEW_PASSWORD='YourStr0ng!Pass' ./SETUP.sh --yes      #
#                                                                             #
# =========================================================================== #
#  REQUIREMENTS (installed automatically by this script)                      #
# --------------------------------------------------------------------------- #
#  Operating system : Kali Linux / Debian / Ubuntu (uses apt)                 #
#  Python           : 3.8 or newer                                            #
#                                                                             #
#  System tools (apt):                                                        #
#     nmap               – network discovery & service enumeration            #
#     nikto              – web server scanning                                #
#     whatweb            – web technology fingerprinting                      #
#     wfuzz              – web content discovery / fuzzing                     #
#     metasploit-framework – controlled exploitation                         #
#     exploitdb          – searchsploit (public-exploit correlation)          #
#     zaproxy            – OWASP ZAP web app scanning                         #
#     python3 / venv / pip – runtime                                          #
#     (optional) gvm     – OpenVAS/Greenbone full vulnerability scanning      #
#                                                                             #
#  Python libraries (pip, installed into a local .venv):                      #
#     PyYAML>=6.0        – configuration files                                #
#     rich>=13.0         – colourised CLI output                              #
#     requests>=2.28     – ELK / Faraday / TheHive / Cortex / ZAP APIs         #
#     pyotp>=2.8         – TOTP multi-factor auth (pairs with Aegis/Authy)      #
#     qrcode>=7.0        – QR code shown at MFA enrolment                       #
#     (optional) python-gvm, scikit-learn, joblib                             #
#                                                                             #
# =========================================================================== #
#  ⚖  LEGAL: Use only against systems you own or are explicitly authorized,   #
#  in writing, to test. Unauthorized access is illegal. You are responsible.  #
###############################################################################
set -euo pipefail

# ---- locate ourselves so the script works from anywhere --------------------
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

# ---- options ---------------------------------------------------------------
ASSUME_YES=0
DO_APT=1
for a in "${@:-}"; do
  case "$a" in
    --yes|-y) ASSUME_YES=1 ;;
    --no-apt) DO_APT=0 ;;
    --help|-h) sed -n '2,56p' "$0"; exit 0 ;;
    "") ;;
    *) echo "Unknown option: $a (try --help)"; exit 1 ;;
  esac
done

# ---- pretty output ---------------------------------------------------------
g(){ printf "\033[0;32m%s\033[0m\n" "$*"; }   # green
y(){ printf "\033[0;33m%s\033[0m\n" "$*"; }   # yellow
r(){ printf "\033[0;31m%s\033[0m\n" "$*"; }   # red
b(){ printf "\033[1;36m%s\033[0m\n" "$*"; }   # cyan bold
ask(){ [ "$ASSUME_YES" = "1" ] && return 0; read -r -p "$1 [Y/n] " a; [[ -z "$a" || "$a" =~ ^[Yy] ]]; }

clear 2>/dev/null || true
b "╔══════════════════════════════════════════════════════════════╗"
b "║     Dark_Hunter-APT — One-Click Setup                        ║"
b "║     Automated Penetration Testing Framework                  ║"
b "╚══════════════════════════════════════════════════════════════╝"
echo
y "LEGAL: only test systems you are authorized to test. Press Ctrl+C to abort."
echo

# ---- 0. sanity: python version --------------------------------------------
if ! command -v python3 >/dev/null 2>&1; then
  r "python3 not found. Install Python 3.8+ first."; exit 1
fi
PYV=$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')
g "[0/5] Python $PYV detected."

# ---- 1. system tools (apt) -------------------------------------------------
REQUIRED_BINS=(nmap nikto whatweb wfuzz msfconsole zaproxy searchsploit)
APT_PKGS=(nmap nikto whatweb wfuzz metasploit-framework exploitdb zaproxy python3 python3-venv python3-pip)

if [ "$DO_APT" = "1" ]; then
  if command -v apt-get >/dev/null 2>&1; then
    MISSING=(); for t in "${REQUIRED_BINS[@]}"; do command -v "$t" >/dev/null 2>&1 || MISSING+=("$t"); done
    if [ "${#MISSING[@]}" -gt 0 ]; then
      y "[1/5] Missing system tools: ${MISSING[*]}"
      if ask "      Install them now with apt (needs sudo)?"; then
        sudo apt-get update
        sudo apt-get install -y "${APT_PKGS[@]}"
      else
        y "      Skipped — some features may be unavailable."
      fi
    else
      g "[1/5] All required system tools already present."
    fi
    if ask "      Also install OpenVAS/Greenbone (gvm) for full vuln scanning? (large)"; then
      sudo apt-get install -y gvm && y "      Next, run: sudo gvm-setup (one-time, slow)."
    fi
  else
    y "[1/5] apt-get not found — install these yourself: ${APT_PKGS[*]}"
  fi
else
  y "[1/5] --no-apt: skipping system package install."
fi

# ---- 2. python virtual environment ----------------------------------------
g "[2/5] Creating Python virtual environment (.venv) ..."
python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install --upgrade pip >/dev/null

# ---- 3. python dependencies (embedded — no requirements.txt needed) --------
g "[3/5] Installing Python dependencies ..."
PY_DEPS=(PyYAML rich requests pyotp qrcode)
if [ -f requirements.txt ]; then
  pip install -r requirements.txt
else
  pip install "${PY_DEPS[@]}"
fi

# ---- 4. launcher + working dirs -------------------------------------------
g "[4/5] Creating the ./dark-hunter launcher ..."
chmod +x dark_hunter.py 2>/dev/null || true
mkdir -p logs/audit logs/raw reports
cat > dark-hunter <<EOF
#!/usr/bin/env bash
cd "$HERE"
source .venv/bin/activate
exec python dark_hunter.py "\$@"
EOF
chmod +x dark-hunter

# ---- 5. admin account ------------------------------------------------------
g "[5/5] Account setup — create the login you will use."
if [ -f config/users.json ]; then
  y "      An account already exists — leaving it untouched."
  y "      (Change a password later: ./dark-hunter user passwd <name>)"
elif ask "      Create your admin username & password now?"; then
  if [ "$ASSUME_YES" = "1" ]; then
    if [ -n "${DH_USER:-}" ] && [ -n "${DH_NEW_PASSWORD:-}" ]; then
      python dark_hunter.py init --user "$DH_USER" && g "      ✓ admin '$DH_USER' created."
    else
      y "      Non-interactive: set DH_USER and DH_NEW_PASSWORD, or run ./dark-hunter init later."
    fi
  else
    python dark_hunter.py init || y "      Skipped — run ./dark-hunter init later."
  fi
else
  y "      Skipped. Create it later with: ./dark-hunter init"
fi

# ---- done + usage guide ----------------------------------------------------
echo
g "══════════════════════ ✅ Installation complete ══════════════════════"
echo
b "USAGE GUIDE"
echo "  Check your tools:        ./dark-hunter doctor"
echo "  Run a full assessment:   ./dark-hunter scan <target>     # IP, CIDR, host, or URL"
echo "  Faster (no fuzzing):     ./dark-hunter scan <target> --no-fuzz"
echo "  Discovery + vulns only:  ./dark-hunter scan <target> --phases network,vuln"
echo "  Manage users (RBAC):     ./dark-hunter user add alice --roles pentester"
echo "  Review the audit log:    ./dark-hunter logs tail   /   ./dark-hunter logs verify"
echo
echo "  Reports are written to:  ./reports/   (HTML, Markdown, JSON)"
echo "  More docs:               ./README.md  and  ./docs/"
echo
y "⚖  Only test systems you are authorized to test."
echo
# Final self-check (non-fatal).
./dark-hunter doctor || true
