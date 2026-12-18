# Dark_Hunter-APT — Screenshot Capture Checklist

**Purpose:** This is the exact, numbered set of commands to run **in your own
terminal** so you can capture real screenshots for the project report. The
framework never fabricates screenshots — these are your genuine screen captures.

**How to capture on Kali/Linux:**
- Full screen: press **PrtSc** (saves to `~/Pictures`).
- A region you select: **Shift + PrtSc**.
- The active window: **Alt + PrtSc**.
- Or use the **Screenshot** app from the menu (`gnome-screenshot` / `flameshot`).

**Before you start:**
```bash
cd ~/Desktop/tools/Dark_Hunter-APT
source .venv/bin/activate          # if you used install.sh: use ./dark-hunter instead of python dark_hunter.py
export DH_PASSWORD='<your-bob-or-admin-password>'   # optional; or just type it when prompted
```

Each item below lists the **command**, **what to capture**, and the **report
placeholder** it fills (the `[SCREENSHOT N: …]` markers in the generated report
and in `PROJECT_REPORT.md`).

---

### 📸 1 — Tool banner, environment & self-check
```bash
python dark_hunter.py doctor
```
**Capture:** the Dark_Hunter-APT ASCII banner + the "Tool availability" / "Python
libraries" list all showing **OK**.
→ *Fills: report SCREENSHOT 1 (launch banner) + "Configured Environment".*

---

### 📸 2 — Create the admin account (RBAC bootstrap)
```bash
python dark_hunter.py init --user admin
```
**Capture:** the `✓ Admin 'admin' created.` confirmation.
→ *Fills: Authentication & Authorization deliverable.*

---

### 📸 3 — Add a user and list users (RBAC in action)
```bash
python dark_hunter.py user add bob --user admin --roles pentester
python dark_hunter.py user list --user admin
```
**Capture:** the users table showing `admin` and `bob` with their roles.
→ *Fills: AUTH_RBAC — "Administration Cookbook".*

---

### 📸 4 — (Optional) Enrol MFA
```bash
python dark_hunter.py user enroll-mfa --user admin
```
**Capture:** the `otpauth://` provisioning URI output.
→ *Fills: AUTH_RBAC — MFA.*

---

### 📸 5 — Full assessment in ONE command (point at a target, it runs everything)
```bash
python dark_hunter.py scan scanme.nmap.org --user bob --timing 4
```
**Capture:** the legal reminder line + the phase log running through
network → vuln → web → content-discovery → exploitation (map) → post, then the
"Top findings" table and the "Reports:" paths.
→ *Fills: "takes a URL/IP and runs the full pen test with all integrated tools".*

---

### 📸 6 — Network discovery & service enumeration (Nmap)
```bash
python dark_hunter.py scan scanme.nmap.org --user bob --phases network --timing 4
```
**Capture:** the run log + the "Top findings" table listing open ports
(22/ssh, 80/http, …).
→ *Fills: Core Module — Network Scanning.*

---

### 📸 7 — Vulnerability assessment (Searchsploit correlation)
```bash
python dark_hunter.py scan scanme.nmap.org --user bob --phases network,vuln --timing 4
```
**Capture:** the HIGH findings "Public exploits may match 'OpenSSH …' / 'Apache …'"
with risk score 100.
→ *Fills: Core Module — Vulnerability Assessment.*

---

### 📸 8 — Web scanning (WhatWeb + Nikto)
```bash
python dark_hunter.py scan scanme.nmap.org --user bob --phases network,web --web --timing 4
```
**Capture:** Nikto findings (e.g. mod_negotiation, missing security headers) in
the summary table.
→ *Fills: Core Module — Web Scanning.*

---

### 📸 9 — Controlled exploitation mapping (Metasploit)
```bash
python dark_hunter.py scan scanme.nmap.org --user bob --phases network,exploit --no-verify --timing 4
```
**Capture:** the "Candidate exploitation paths identified" finding (modules are
*mapped*, none fired).
→ *Fills: Core Module — Exploitation (controlled).*

---

### 📸 10 — The generated HTML report
```bash
xdg-open "$(ls -t reports/*.html | head -1)"
```
**Capture:** the report open in your browser — executive summary cards + a
finding with evidence.
→ *Fills: Deliverable — Automated Report Generation.*

---

### 📸 11 — Accountability: audit log + integrity
```bash
python dark_hunter.py logs tail --n 20
python dark_hunter.py logs verify
```
**Capture:** recent audit events **and** the `✓ audit chain intact (N events)` line.
→ *Fills: Monitoring & Logging deliverable.*

---

### 📸 12 — (Optional) Run the test suite
```bash
python tests/test_core.py
```
**Capture:** `7/7 tests passed`.
→ *Fills: Quality assurance appendix.*

---

## Tip: assemble evidence quickly
Every command above also writes real artefacts you can screenshot in bulk later:
- raw tool output: `logs/raw/`  (nmap XML, nikto txt, msf output, searchsploit JSON)
- reports: `reports/*.html|md|json`
- audit trail: `logs/audit/audit-*.jsonl`

Drop each screenshot into the matching `[SCREENSHOT N]` slot in
`PROJECT_REPORT.md` (or the generated HTML report) and export to PDF.
