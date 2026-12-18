# Dark_Hunter-APT — Authentication & Authorization

**Document:** Deliverable 5 — Authentication & Authorization (RBAC) Setup
**Version:** 1.0.0

---

## 1. Overview

Access to Dark_Hunter-APT is controlled by two layers:

1. **Authentication** — *who are you?* Username + password (+ optional TOTP MFA).
2. **Authorization (RBAC)** — *what may you do?* Every action maps to a
   permission; roles grant permissions; users hold roles.

Both are implemented in `core/auth.py`. User records live in
`config/users.json` (file mode `0600`); role definitions live in
`config/roles.yaml`.

---

## 2. Authentication

### 2.1 Password storage
Passwords are hashed with **PBKDF2-HMAC-SHA256** from the Python standard
library — no compiled dependency — using a random 16-byte salt per user and a
high iteration count (default **480,000**). Stored format:

```
pbkdf2_sha256$<iterations>$<base64-salt>$<base64-hash>
```

Verification uses `hmac.compare_digest` (constant-time) to resist timing
attacks. A dummy hash is computed on unknown usernames to resist user
enumeration by timing.

### 2.2 Password policy (configurable in `config.yaml`)
Enforced on every create/change:

| Rule | Default |
|------|---------|
| Minimum length | 12 |
| Uppercase required | yes |
| Lowercase required | yes |
| Digit required | yes |
| Symbol required | yes |
| Reject common passwords | yes |

### 2.3 Account lockout
After `max_failed_logins` (default **5**) consecutive failures, the account is
locked for `lockout_minutes` (default **15**). Lockouts and denials are audited.

### 2.4 Multi-Factor Authentication (TOTP, RFC 6238 — PyOTP + Aegis)
MFA is standard TOTP via `pyotp`, paired with an authenticator app (Aegis
Authenticator, Google Authenticator, Authy, FreeOTP). `user enroll-mfa` shows an
`otpauth://` QR to scan; the app then generates the rotating 6-digit code entered
at login.

```bash
./dark-hunter user enroll-mfa alice     # show QR + confirm one live code to activate
./dark-hunter user disable-mfa alice    # clear the secret → password-only login
```

- Enrolment generates a secret, displays the QR (and the key in text for manual
  entry), and requires **one confirming code** before activation — a mis-scanned
  secret can never lock the account out.
- Settings under `auth.mfa`: `issuer` (app label), `digits` (6), `period` (30s),
  `valid_window` (±1 step for clock drift). No network or external account used.
- Login verifies the submitted code with `pyotp`; a wrong code is denied and
  audited (`invalid MFA code`). `$DH_MFA` supplies the code non-interactively.
- The secret lives only in the `0600` user store (never logged). TOTP logic is in
  `core/auth.py`; QR rendering is in `core/totp_mfa.py`.

### 2.5 Non-interactive authentication (automation/CI)
For pipelines, credentials come from environment variables instead of prompts:
`DH_USER`, `DH_PASSWORD`, and the authenticator code via `DH_MFA`. Use a secrets
manager — never hard-code these.

---

## 3. Authorization (RBAC)

### 3.1 Permissions
| Permission | Grants |
|------------|--------|
| `scan.network` | Nmap discovery / enumeration |
| `scan.web` | WhatWeb, Nikto, ZAP passive |
| `scan.vuln` | Searchsploit / OpenVAS |
| `scan.fuzz` | Wfuzz / ZAP active content discovery |
| `exploit.run` | Metasploit map + non-destructive `check` |
| `exploit.aggressive` | Enables actual exploit/brute techniques (still gated) |
| `postexploit.run` | Post-exploitation impact analysis |
| `report.generate` / `report.view` | Create / read reports |
| `integration.push` | Push findings to Faraday/TheHive/Cortex/ELK |
| `logs.view` | Read the audit log |
| `users.manage` | Create/disable users, reset passwords, assign roles |
| `*` | All permissions (admin) |

### 3.2 Built-in roles (`config/roles.yaml`)

| Role | Permissions (summary) | MFA required |
|------|-----------------------|:------------:|
| `admin` | `*` (everything, incl. user management) | ✅ |
| `lead_pentester` | all testing incl. `exploit.aggressive`, logs | ✅ |
| `pentester` | scan + fuzz + `exploit.run` + reports | ❌ |
| `analyst` | scan + vuln + reports (no exploitation) | ❌ |
| `auditor` | `report.view` + `logs.view` only | ❌ |

### 3.3 Enforcement
Every privileged action checks the operator's effective permissions:
- the **orchestrator** only runs a phase if the `RunContext` holds its permission;
- **modules** that require escalation (e.g. active exploitation) re-check inside the module;
- user-management commands require `users.manage`.

```python
user.require("exploit.aggressive")   # raises AuthError if not permitted
```

---

## 4. Administration Cookbook

```bash
# First run — creates the admin (prompts for a strong password)
./dark-hunter init

# Create users with roles
./dark-hunter user add alice --roles pentester
./dark-hunter user add sam   --roles analyst
./dark-hunter user add deep  --roles lead_pentester

# List, disable, re-enable, change roles, reset password
./dark-hunter user list
./dark-hunter user disable alice
./dark-hunter user enable  alice
./dark-hunter user roles   alice --roles analyst
./dark-hunter user passwd  alice

# Enable TOTP MFA for a user (scan the QR with Aegis/Authy, confirm one code)
./dark-hunter user enroll-mfa deep
```

**Verified behaviour** (live): logging in as `admin`, creating `bob` (pentester),
and listing users all succeed and are written to the audit trail
(`auth.login`, `auth.user.create`).

---

## 5. Hardening Recommendations

- Require MFA for every role that can exploit or manage users.
- Keep `config/users.json` at mode `0600`, owned by the service account (the framework sets this automatically).
- Rotate passwords and review `user list` / audit logs periodically.
- Run the CLI as a non-root user; grant capabilities only where needed (e.g. SYN scans).
- Store integration secrets in a secrets manager exposed as env vars at runtime.
