<div align="center">

# 🦇 Dark_Hunter-APT

### Automated Penetration Testing Framework

*A modular, safety-first orchestrator that unifies Nmap, Searchsploit/OpenVAS, Nikto, WhatWeb, Wfuzz, OWASP ZAP and the Metasploit Framework behind one role-based, auditable workflow — point it at a URL or IP and it runs the full assessment and reports.*

![version](https://img.shields.io/badge/version-1.0.0-red)
![python](https://img.shields.io/badge/python-3.8%2B-blue)
![platform](https://img.shields.io/badge/platform-Kali%20%7C%20Debian%20%7C%20Ubuntu-informational)
![license](https://img.shields.io/badge/license-MIT-green)

</div>

---

> ## ⚖️ LEGAL & ETHICAL USE — READ FIRST
> Dark_Hunter-APT is for **authorized security testing only**. Scanning or
> exploiting systems **without explicit, written permission is illegal** in most
> jurisdictions (e.g. the Computer Fraud and Abuse Act, the UK Computer Misuse
> Act, and equivalents worldwide).
>
> This tool stays **non-destructive by default** and **logs every action** for
> accountability, but it does **not** verify your authorization — it runs against
> whatever target you give it. **You are solely responsible** for ensuring you
> have written permission to test that target.

---

## 📄 Project report, presentation & evidence

| Deliverable | Where |
|---|---|
| Full project report (PDF) | [`docs/Automated Penetration Testing Framework.pdf`](docs/Automated%20Penetration%20Testing%20Framework.pdf) |
| Presentation deck (PPTX) | [`docs/Automated Penetration Testing Framework.pptx`](docs/Automated%20Penetration%20Testing%20Framework.pptx) |
| Technical write-up | [`PROJECT_REPORT.md`](PROJECT_REPORT.md) |
| Design docs | [`docs/`](docs/) — architecture, auth & RBAC, safety & compliance, monitoring & logging |
| Sample assessment report | [`reports/`](reports/) — HTML / Markdown / JSON from a real run against `scanme.nmap.org` |
| Raw tool output | [`logs/raw/`](logs/raw/) — Nmap XML, Nikto, WhatWeb, Wfuzz, Searchsploit, Metasploit |
| Audit trail | [`logs/audit/`](logs/audit/) — hash-chained JSON-lines log of every action |

---

## ✨ What it does

Dark_Hunter-APT runs a complete assessment as a single, repeatable workflow:

| Phase | Module | Tools | What happens |
|-------|--------|-------|--------------|
| 🔍 **Discovery** | `network_scan` | Nmap | Host discovery + service/version enumeration |
| 🧪 **Vuln assessment** | `vuln_assess` | Searchsploit, OpenVAS/GVM | Correlate banners to public exploits; full network vuln scan |
| 🌐 **Web scanning** | `web_scan` | WhatWeb, Nikto, OWASP ZAP | Fingerprinting, server issues, passive web scan |
| 🧨 **Web fuzzing** | `web_fuzz` | Wfuzz, ZAP active | Content/endpoint discovery |
| 🎯 **Exploitation** | `exploitation` | Metasploit | *Map → verify (`check`) → (gated) exploit* |
| 📊 **Post-exploitation** | `post_exploit` | Metasploit post | Non-intrusive impact analysis |
| 🧠 **Prioritization** | `ml.prioritize` | heuristic / scikit-learn | Rank findings by risk score (0–100) |
| 🔗 **Integrations** | `integrations` | Faraday, TheHive, Cortex, ELK | Push findings to your platforms |
| 📄 **Reporting** | `reporting` | — | HTML + Markdown + JSON reports |

**Built-in safety & governance**

- 🔐 **Login + RBAC** — 5 roles (`admin`, `lead_pentester`, `pentester`, `analyst`, `auditor`), strong password policy, account lockout, and **TOTP MFA (RFC 6238)** — scan a QR with **Aegis Authenticator** (or Google Authenticator / Authy) at enrolment, then enter the rotating 6-digit code at login.
- 🎯 **Point-and-run** — give it a URL/IP and it runs the full chain; a one-line legal reminder is shown and the operator is responsible for authorization.
- 🛡️ **Non-destructive by default** — DoS/brute/exploit techniques are blocked unless you explicitly, provably opt in.
- 🧾 **Tamper-evident audit log** — every action is recorded in a SHA-256 **hash chain** you can verify.

---

## 🚀 Quick install (one command)

> Works out of the box on **Kali Linux** (most tools are preinstalled). Also works on Debian/Ubuntu.

```bash
# 1. Get the framework
git clone https://github.com/Dark-Knight-6509/Implementing-an-Automated-Penetration-Testing-Framework.git Dark_Hunter-APT
cd Dark_Hunter-APT

# 2. Run the one-click installer
chmod +x SETUP.sh
./SETUP.sh
```

> ⭐ **`SETUP.sh` is the single, self-contained one-click installer** — it lists
> every requirement, installs the system tools + Python libraries, sets up your
> login, and runs a health check, all by itself. (`install.sh` is an equivalent
> alternative.) Run `./SETUP.sh --help` to see the full requirements & guide.

The installer will:
1. detect and (with your OK) `apt install` any missing tools — Nmap, Nikto, WhatWeb, Wfuzz, Metasploit, Exploit-DB, OWASP ZAP;
2. create a Python virtual environment in `.venv` and install the Python deps;
3. create a convenience launcher called **`./dark-hunter`**;
4. **prompt you to set up your admin username & password** (your own credentials — nothing is pre-set);
5. run a self-check (`doctor`).

> 🔐 **No default credentials.** Dark_Hunter-APT ships with no username/password.
> You choose your admin login during installation (step 4), and the strong-password
> policy is enforced then. For automated installs, export `DH_USER` and
> `DH_NEW_PASSWORD` before `./SETUP.sh --yes` to seed it non-interactively.

Non-interactive install (CI/servers):
```bash
./SETUP.sh --yes            # auto-approve apt installs
./SETUP.sh --no-apt         # Python venv only (tools already present)
```
> (`install.sh` accepts the same `--yes` / `--no-apt` flags and `DH_USER` /
> `DH_NEW_PASSWORD` env vars if you prefer it.)

### Manual install (if you prefer)
```bash
sudo apt update && sudo apt install -y nmap nikto whatweb wfuzz \
     metasploit-framework exploitdb zaproxy python3-venv
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

---

## 🧭 First run

Your admin account was created during `./SETUP.sh` (step 4). If you skipped it —
or installed manually — create it now with `./dark-hunter init` (it prompts for a
username and a strong password). Then:

```bash
# 1) Check everything is wired up
./dark-hunter doctor

# 2) Run an assessment — just point it at a target
./dark-hunter scan <target>        # target = IP, CIDR, hostname, or URL

# (Set up / change your login any time)
./dark-hunter init                 # first admin (username + password)
./dark-hunter users                # list the accounts present (shortcut for 'user list')
./dark-hunter user passwd <name>   # change an existing password
./dark-hunter user enroll-mfa <name>   # enable TOTP MFA (scan the QR with Aegis/Authy/etc.)
```

`doctor` confirms the external tools, Python libraries and audit chain are wired up:

![dark-hunter doctor output](docs/images/cli-doctor.png)

That's all — `scan <target>` runs the full assessment with every integrated tool
and writes the report. The tool shows a one-line legal reminder and proceeds;
**you are responsible for being authorized to test the target.**

That's it. Reports land in `reports/` as **HTML, Markdown and JSON**.

> 💡 If you didn't run the installer, replace `./dark-hunter` with
> `source .venv/bin/activate && python dark_hunter.py`.

---

## 🎛️ Usage examples

```bash
# Full assessment with every integrated tool (the default)
./dark-hunter scan 192.168.56.101
./dark-hunter scan https://app.example.local

# Faster: discovery + vulnerability assessment only
./dark-hunter scan 192.168.56.101 --phases network,vuln

# Skip the (slower) content-discovery step
./dark-hunter scan https://app.example.local --no-fuzz

# Add a running OWASP ZAP daemon and an OpenVAS scan
zaproxy -daemon -port 8090 &
./dark-hunter scan https://app.example.local --zap --openvas

# Review accountability
./dark-hunter logs tail --n 30
./dark-hunter logs verify          # check the audit hash chain
```

By default, `scan <target>` runs **network → vuln → web → content-discovery →
exploitation (map/verify) → post-exploitation**, then prioritises and reports.

**Controlled exploitation** is deliberately hard to trigger by accident. It needs
*all* of: the `exploit.aggressive` permission, `--aggressive`, a vetted module,
and an explicit confirmation token:
```bash
./dark-hunter scan 10.10.10.5 --phases network,exploit --aggressive \
   --do-exploit --exploit-module exploit/... --confirm-token EXPLOIT-10.10.10.5
```

### Example output (real run against Nmap's public test host)

A full assessment of `scanme.nmap.org` — login, then the phased scan (network →
vuln → web → …):

![Live scan run against scanme.nmap.org](docs/images/cli-scan-run.png)

When it finishes, findings are ranked by risk score and the report paths are
printed:

![Assessment results — top findings by risk score](docs/images/cli-scan-results.png)

Reports land in `reports/` as **HTML, Markdown and JSON**. The HTML report opens
with an executive summary and a detailed, evidence-backed entry per finding:

![Generated HTML report](docs/images/report-html.png)

The complete output of that run is committed as evidence: the generated report
(`reports/report_scanme.nmap.html` / `.md` / `.json`), the raw output of every
tool in `logs/raw/`, and the hash-chained audit trail in `logs/audit/`
(check the chain with `./dark-hunter logs verify`).

---

## 👥 Roles (RBAC)

| Role | Scan | Fuzz | Exploit | Aggressive | Manage users | Audit logs |
|------|:----:|:----:|:-------:|:----------:|:------------:|:----------:|
| `admin` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `lead_pentester` | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ |
| `pentester` | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| `analyst` | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| `auditor` | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |

Manage users: `./dark-hunter user add alice --roles pentester`,
`user disable alice`, `user enroll-mfa alice` (TOTP — scan the QR with an authenticator app).
View the accounts present: `./dark-hunter users` (shortcut for `user list`) —
add `--role pentester` to filter by role, or `--json` for machine-readable output.
See **[User management](#-user-management)** below for every user command.

---

## 👤 User management

All accounts live in `config/users.json` (passwords are stored only as
PBKDF2-HMAC-SHA256 hashes, never in plaintext; the file is written `0600`).
Every change is written to the hash-chained audit log, so `logs verify` will
flag any out-of-band tampering.

**Who can run what.** Creating, deleting, disabling/enabling, changing roles and
changing another user's password all require an authenticated **admin** (the
`users.manage` permission). Listing accounts is open to any local operator.

**Non-interactive / automation.** Every command that would prompt also reads an
environment variable, so nothing needs a TTY:

| Variable | Used by | Purpose |
|----------|---------|---------|
| `DH_USER` | all admin actions, `init` | the username to act **as** (your admin login / the new admin on `init`) |
| `DH_PASSWORD` | all admin actions | your admin login password |
| `DH_MFA` | login & `enroll-mfa` (when MFA is used) | the 6-digit code from your authenticator app (e.g. Aegis) |
| `DH_NEW_PASSWORD` | `init`, `user add`, `user passwd` | the password being **set** for the target account |
| `DH_CONFIRM_DELETE` | `user delete` | must equal the username being deleted, to confirm |
| `DH_CONFIRM_REENROLL` | `user enroll-mfa` (re-enrol) | set to `re-enroll` to replace an existing enrolment non-interactively |
| `DH_CONFIRM_DISABLE_MFA` | `user disable-mfa` | set to `disable-mfa` to turn MFA off non-interactively |

> Replace `./dark-hunter` with `source .venv/bin/activate && python dark_hunter.py`
> if you installed manually.

### Create the first admin — `init`
```bash
# Interactive: prompts for username + password (entered twice)
./dark-hunter init

# Non-interactive
DH_USER=admin DH_NEW_PASSWORD='Password@1234' ./dark-hunter init

# Re-seed the admin even though users already exist
DH_USER=admin DH_NEW_PASSWORD='Password@1234' ./dark-hunter init --force
```

### Add a user — `user add`
```bash
# Prompts for the new user's password
./dark-hunter user add alice --roles pentester

# One or more roles; defaults to 'analyst' if --roles is omitted
./dark-hunter user add carol --roles analyst auditor

# Fully non-interactive
DH_USER=admin DH_PASSWORD='Password@1234' DH_NEW_PASSWORD='Alice#2026pw' \
  ./dark-hunter user add alice --roles pentester
```

### List users — `user list` / `users`
```bash
./dark-hunter users                     # shortcut for 'user list'
./dark-hunter user list                 # same thing
./dark-hunter user list --role pentester   # filter by role
./dark-hunter user list --json          # machine-readable
```

### Change a password — `user passwd`
```bash
# Prompts for the new password
./dark-hunter user passwd alice

# Non-interactive (also clears any failed-login lockout on that account)
DH_USER=admin DH_PASSWORD='Password@1234' DH_NEW_PASSWORD='NewStr0ng!Pass' \
  ./dark-hunter user passwd alice
```

### Modify roles — `user roles`
```bash
# Replaces the user's role set (not additive) and recomputes permissions
./dark-hunter user roles alice --roles lead_pentester
./dark-hunter user roles alice --roles pentester analyst
```

### Disable / enable — `user disable` / `user enable`
```bash
# Block login but KEEP the account and its audit history (reversible)
./dark-hunter user disable bob
./dark-hunter user enable bob
```

### Delete a user — `user delete`
```bash
# Interactive: asks you to re-type the username to confirm
./dark-hunter user delete bob

# Non-interactive: DH_CONFIRM_DELETE must equal the target username
DH_USER=admin DH_PASSWORD='Password@1234' DH_CONFIRM_DELETE='bob' \
  ./dark-hunter user delete bob
```
Deletion is **permanent** and removes the account from `config/users.json`.
Guards: you cannot delete the account you are logged in as, and the framework
refuses to delete the **last remaining admin** (so you can never lock yourself
out). Prefer `user disable` when you want to keep the account's history.

### TOTP MFA (PyOTP + Aegis Authenticator)

MFA is standard **TOTP (RFC 6238)**: a user enrols by scanning a QR code with an
authenticator app — **[Aegis Authenticator](https://getaegis.app/)** (open-source,
Android) or Google Authenticator / Authy / FreeOTP — which then generates the
rotating **6-digit code** entered at login. No network or external account is
needed; verification is done locally with [PyOTP](https://pyauth.github.io/pyotp/).

> ⚙️ Settings live under `auth.mfa` in `config/config.yaml`: `issuer` (the label
> shown in the app), `digits` (6), `period` (30s — Aegis/Authy default), and
> `valid_window` (±1 step for clock drift). Check status with `./dark-hunter doctor`.

#### Enable MFA — `user enroll-mfa`
```bash
./dark-hunter user enroll-mfa alice
```
Generates a secret, shows an **`otpauth://` QR** (plus the key in text to type
manually), and asks for **one current code to confirm** before activating — so a
mis-scanned secret can never lock the account out. Add the QR to Aegis, enter the
6-digit code it shows, done. If the user is already enrolled, the command asks you
to confirm first (type `re-enroll`, set `DH_CONFIRM_REENROLL=re-enroll`, or pass
`--force`) — note this generates a **new** secret and invalidates the old entry.

Creating a user (`user add`) does **not** force MFA — enable it afterwards with
`enroll-mfa`.

#### Disable MFA — `user disable-mfa`
Clear the user's TOTP secret; they then log in with their password alone.
```bash
./dark-hunter user disable-mfa alice
# Non-interactive (skip the confirmation):
DH_CONFIRM_DISABLE_MFA=disable-mfa ./dark-hunter user disable-mfa alice   # or: --force
```
Audits `auth.mfa.disable`. To switch MFA back on, run `user enroll-mfa` again.

#### Log in with MFA
Any command that requires login first checks the password, then (if MFA is
enrolled) prompts for the authenticator code:

```bash
# Interactive: enter the 6-digit code from Aegis at the prompt.
./dark-hunter scan 10.0.0.5

# Non-interactive: supply the current code via $DH_MFA.
DH_USER=alice DH_PASSWORD='Alice#2026pw' DH_MFA=123456 ./dark-hunter scan 10.0.0.5
```

> ℹ️ Codes are accepted within a ±`valid_window` step of the server clock, so keep
> the device time in sync. A wrong code is denied and audited
> (`auth.login … invalid MFA code`). If a user loses their device, an admin can
> `user disable-mfa <name>` then re-enrol.

### Password policy
New passwords must satisfy the policy in `config/config.yaml` (`auth.password_policy`).
Defaults: **≥ 12 characters**, and at least one **uppercase**, one **lowercase**,
one **digit** and one **symbol**, and not a well-known common password.

---

## ⚙️ Configuration

Everything lives in **`config/config.yaml`** (safety, auth policy, tools,
integrations, reporting, ML). Secrets are **never** stored there — they come from
environment variables, e.g. `DH_GVM_PASS`, `DH_ELK_PASS`, `DH_THEHIVE_KEY`.

Enable an integration by flipping `enabled: true` under `integrations:` and
setting its secret env var. See **`docs/INSTALL_HEAVY_STACKS.md`** for OpenVAS,
ELK, TheHive/Cortex and Faraday setup.

---

## 📂 Project layout

```
Implementing-an-Automated-Penetration-Testing-Framework/
├── dark_hunter.py        # CLI entrypoint
├── core/                 # config, auth/RBAC, target/safety guard, logging, reporting, orchestrator
├── modules/              # network_scan, vuln_assess, web_scan, web_fuzz, exploitation, post_exploit
│   └── integrations/     # faraday / thehive / cortex / elk
├── ml/                   # risk prioritisation (heuristic + optional model)
├── config/               # config.yaml, roles.yaml (users.json is created on init — see below)
├── scripts/              # example custom check
├── tests/                # pytest suite for the core modules
├── docs/
│   ├── Automated Penetration Testing Framework.pdf    # full project report
│   ├── Automated Penetration Testing Framework.pptx   # presentation deck
│   ├── ARCHITECTURE.md · AUTH_RBAC.md · SAFETY_COMPLIANCE.md
│   ├── MONITORING_LOGGING.md · INSTALL_HEAVY_STACKS.md · SCREENSHOT_CHECKLIST.md
│   └── images/           # screenshots used in this README
├── reports/              # sample report from the scanme.nmap.org run; new reports land here
├── logs/
│   ├── audit/            # hash-chained audit trail (JSON lines) of the sample runs
│   └── raw/              # raw tool output: nmap XML, nikto, whatweb, wfuzz, searchsploit, msf
├── PROJECT_REPORT.md     # technical project write-up
├── requirements.txt
├── SETUP.sh              # ⭐ one-click installer (system tools + venv + login + health check)
├── install.sh            # equivalent installer (same --yes / --no-apt flags)
└── dark-hunter           # convenience launcher (rewritten for your machine by the installer)
```

**Not committed, by design**

| Path | Why it is absent |
|---|---|
| `config/users.json` | The account store: PBKDF2 password hashes and TOTP MFA seeds. It is created on *your* machine by `./SETUP.sh` or `./dark-hunter init`. `SETUP.sh` skips account creation when the file already exists, so shipping one would lock every new install out — and Dark_Hunter-APT deliberately ships with **no default credentials**. |
| `.venv/` | The Python virtual environment, created by the installer. |

---

## 🩺 Troubleshooting

| Symptom | Fix |
|---------|-----|
| `No users exist yet` | Run `./dark-hunter init` |
| `Pre-flight check failed` | The target isn't a valid IP/CIDR/hostname/URL — fix the target string |
| A tool shows `MISSING` in `doctor` | `sudo apt install <tool>` (see Quick install) |
| OpenVAS "not performed" | Provision GVM — see `docs/INSTALL_HEAVY_STACKS.md`, then `--openvas` |
| Running headless/CI | Set `DH_USER` + `DH_PASSWORD` env vars instead of interactive login |

---

## 📜 License

MIT — see [`LICENSE`](LICENSE). Use responsibly and legally.

<div align="center">
<sub>Dark_Hunter-APT · authorized security testing only · hunt responsibly 🦇</sub>
</div>
