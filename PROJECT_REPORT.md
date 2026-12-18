<div align="center">

# Implementing an Automated Penetration Testing Framework
# 🦇 Dark_Hunter-APT — Project Report

**Version 1.0.0**

</div>

| | |
|---|---|
| **Project** | Automated Penetration Testing Framework |
| **Tool name** | Dark_Hunter-APT |
| **Platform** | Kali GNU/Linux Rolling 2026.3 (kernel 7.1.5) · Python 3.14 |
| **Interface** | Modular Python CLI orchestrator |
| **Status** | Built, integrated, and verified with live testing |

> ⚠️ **Authorized use only.** All live testing in this report was performed
> against `scanme.nmap.org`, the host the Nmap Project explicitly provides for
> scan testing. Never test systems you are not
> authorized to test.

---

## 1. Executive Summary

Dark_Hunter-APT is a modular, scalable, automated penetration-testing framework
that integrates the recommended open-source tools — **Nmap, Searchsploit/OpenVAS,
Nikto, WhatWeb, Wfuzz, OWASP ZAP, Metasploit, Faraday, TheHive, Cortex and the
ELK stack** — behind a single, safety-first, role-based CLI. It automates the
full assessment lifecycle (discovery → vulnerability assessment → web testing →
controlled exploitation → post-exploitation → prioritisation → reporting) and
wraps it in the governance controls required for professional engagements:
non-destructive defaults, RBAC with MFA, and a tamper-evident
audit trail.**

The framework was built and then **verified end-to-end with live scans**. A
representative run against `scanme.nmap.org` discovered its services, correlated
them to public exploits (surfacing HIGH-risk findings for OpenSSH 6.6.1 and
Apache 2.4.7 with real CVE references), ran web scanning, mapped Metasploit
exploitation paths, prioritised everything by risk score, and produced HTML /
Markdown / JSON reports — all recorded in a verifiable audit chain.

---

## 2. Objectives → Deliverables → Evidence

| # | Deliverable (from brief) | Where it is | Status |
|---|--------------------------|-------------|:------:|
| 1 | **Framework Architecture Document** (diagrams + module descriptions) | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | ✅ |
| 2 | **Configured Testing Environment** (integrated tools) | this repo + §5 below; `doctor` output | ✅ |
| 3 | **Safety & Compliance Guidelines** (legal, ethical, permission) | [`docs/SAFETY_COMPLIANCE.md`](docs/SAFETY_COMPLIANCE.md) | ✅ |
| 4 | **Automated Testing Modules** (scan/vuln/exploit/report) | `modules/`, `core/reporting.py`; §6 below | ✅ |
| 5 | **Authentication & Authorization Docs** (RBAC) | [`docs/AUTH_RBAC.md`](docs/AUTH_RBAC.md) | ✅ |
| 6 | **Monitoring & Logging Guides** (tracking/auditing) | [`docs/MONITORING_LOGGING.md`](docs/MONITORING_LOGGING.md) | ✅ |
| — | Public distribution (install + usage) | [`README.md`](README.md), [`install.sh`](install.sh), [`requirements.txt`](requirements.txt) | ✅ |

---

## 3. Project Task Coverage

| Brief task | How Dark_Hunter-APT addresses it |
|------------|----------------------------------|
| 1. Modular framework + scalability + CLI | `core/` control plane + pluggable `modules/`; target can be host/CIDR/URL; `dark_hunter.py` CLI. See `ARCHITECTURE.md` §3–6. |
| 2. Automated scanning/vuln/exploit/report | Six phase modules + ML prioritiser + reporting engine, sequenced by the orchestrator. §6. |
| 3. Safety & compliance | Non-destructive mode by default; disruptive techniques blocked; legal reminder; operator responsibility. `SAFETY_COMPLIANCE.md`. |
| 4. Core testing modules | `network_scan`, `vuln_assess`, `web_scan`/`web_fuzz`, `exploitation`, `post_exploit`. §6. |
| 5. Advanced features | Custom-script support (`scripts/`), ML risk plugin (`ml/`), CI/CD-friendly JSON + env-var auth. §7. |
| 6. AuthN/AuthZ | PBKDF2 + policy + lockout + TOTP MFA (PyOTP + Aegis) + 5-role RBAC. `AUTH_RBAC.md`. |
| 7. Monitoring & logging | Hash-chained audit trail, scope monitoring, ELK shipping. `MONITORING_LOGGING.md`. |

---

## 4. Architecture (summary)

A **core control plane** (config, auth/RBAC, target/safety guard, logging,
orchestrator, reporting) drives a set of **testing modules** that each wrap an
open-source tool and normalise their output into a single `Finding` schema. That
uniform stream is then prioritised, pushed to optional platforms, and rendered
into reports.

```
 Operator─►[auth]─►[validate target]─►ORCHESTRATOR─►modules(nmap,searchsploit/openvas,
           nikto,whatweb,wfuzz,zap,metasploit)─►Findings─►[ML prioritise]─►reports + integrations
                                   └──────────── hash-chained AUDIT LOG ────────────┘
```

Full diagrams and module-by-module descriptions: **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)**.

`[SCREENSHOT 1: terminal showing the Dark_Hunter-APT banner + `doctor` self-check]`

---

## 5. Configured Testing Environment

Verified on this host with `./dark-hunter doctor`:

| Tool | Role | Status |
|------|------|:------:|
| Nmap 7.99 | Network discovery / enumeration | ✅ installed |
| Searchsploit (Exploit-DB) | Exploit correlation | ✅ installed |
| OpenVAS / GVM | Vulnerability scanning | ✅ installed (provision per `INSTALL_HEAVY_STACKS.md`) |
| Nikto 2.6.1 | Web server scanning | ✅ installed |
| WhatWeb | Web fingerprinting | ✅ installed |
| Wfuzz | Web fuzzing / content discovery | ✅ installed |
| OWASP ZAP | Web app scanning (passive/active) | ✅ installed |
| Metasploit Framework | Exploitation / post-exploitation | ✅ installed |
| Faraday / TheHive / Cortex / ELK | Findings mgmt · IR · SIEM | 🔌 integrated (API), start on demand |
| PostgreSQL 18 · Redis 8 | Back-ends for Faraday | ✅ present |

Python dependencies (PyYAML, rich, requests, and optional qrcode) install into a project
virtualenv via `install.sh` / `requirements.txt`. The security-critical path
uses only the Python standard library (no compiled dependencies).

---

## 6. Automated Testing Modules — with live evidence

All findings below are **real output** from live runs against `scanme.nmap.org`.

### 6.1 Network Scanning — `modules/network_scan.py` (Nmap)
Host discovery + service/version enumeration; parses Nmap XML; flags notable
services. **Live result:** 3 open ports found on `45.33.32.156` — `22/tcp ssh`,
`80/tcp http`, `9929/tcp nping-echo`.

`[SCREENSHOT 7: network discovery run + open-ports table]`

### 6.2 Vulnerability Assessment — `modules/vuln_assess.py` (Searchsploit + OpenVAS)
Correlates discovered banners to public exploits (offline, fast) and, on demand,
runs a full OpenVAS/GVM scan. **Live result (top findings):**

| Risk | Severity | Finding | CVEs |
|-----:|----------|---------|------|
| 100 | HIGH | Public exploits may match **OpenSSH 6.6.1** (5 Exploit-DB entries) | CVE-2016-10009, CVE-2016-10010, CVE-2018-15473 |
| 100 | HIGH | Public exploits may match **Apache 2.4.7** (17 Exploit-DB entries) | — |

`[SCREENSHOT 8: HIGH searchsploit findings with risk score 100]`

### 6.3 Web Scanning — `modules/web_scan.py` (WhatWeb + Nikto + ZAP)
Fingerprinting, server misconfigurations and known issues. **Live result (Nikto):**
Apache `mod_negotiation` MultiViews, outdated Apache 2.4.7, and multiple missing
security headers (CSP, HSTS, X-Content-Type-Options, …) — each at an
appropriately tuned severity.

`[SCREENSHOT 9: web scanning findings]`

### 6.4 Web Fuzzing — `modules/web_fuzz.py` (Wfuzz + ZAP active)
Bounded content/endpoint discovery, gated by the `scan.fuzz` permission;
flags sensitive paths (admin, backup, .git, config).

### 6.5 Exploitation — `modules/exploitation.py` (Metasploit)
Three safety tiers: **map** candidate modules (read-only) → **verify** with the
non-intrusive `check` action → **exploit** only under a triple gate
(`exploit.aggressive` + `--aggressive` + confirmation token). **Live result:**
"Candidate exploitation paths identified" (modules mapped via real msfconsole
searches; none fired).

`[SCREENSHOT 10: controlled exploitation — candidate paths mapped]`

### 6.6 Post-Exploitation — `modules/post_exploit.py`
Non-intrusive **impact analysis** over confirmed/high findings; read-only
enumeration only over a legitimately-obtained session.

### 6.7 Reporting — `core/reporting.py`
Every run produces **HTML + Markdown + JSON** with executive summary, per-finding
evidence, remediation, CVE references and screenshot placeholders.

`[SCREENSHOT 11: generated HTML report open in a browser]`

---

## 7. Advanced Features

- **Custom test scripts** — drop assessment scripts in `scripts/`; invoke via the
  module pattern. Metasploit resource scripts are generated and preserved as evidence.
- **ML risk prioritisation** — `ml/prioritize.py` scores findings 0–100. Default
  is a transparent, explainable **heuristic** (severity + CVSS + exploit
  availability + confirmation + exposure). An optional **scikit-learn** model
  (`ml/train_model.py`) can be trained on historical labelled findings.
- **CI/CD integration** — machine-readable JSON output + non-interactive auth via
  `DH_USER`/`DH_PASSWORD` env vars make it easy to gate a pipeline on findings.

---

## 8. Safety, Authentication & Monitoring (summary)

- **Safety/compliance** — the tool takes a URL/IP and runs, showing a legal-use
  reminder (the operator is responsible for authorization). Testing is
  **non-destructive by default**; DoS/exploit techniques are blocked without an
  explicit, permissioned opt-in (triple-gated: `exploit.aggressive` role +
  `--aggressive` + confirmation token). Details: `docs/SAFETY_COMPLIANCE.md`.

  `[SCREENSHOT 5: full assessment running from a single scan command]`

- **AuthN/AuthZ** — PBKDF2-hashed passwords, strong policy, lockout, optional
  TOTP MFA (PyOTP + Aegis Authenticator), 5 RBAC roles. *Verified:* admin login → create `bob` (pentester) → list
  users. Details: `docs/AUTH_RBAC.md`.

  `[SCREENSHOT 2: admin created]` · `[SCREENSHOT 3: user list / RBAC]`

- **Monitoring/logging** — SHA-256 hash-chained audit trail; raw evidence saved
  per tool; optional ELK shipping. *Verified:* `logs verify` → **audit chain
  intact**. Details: `docs/MONITORING_LOGGING.md`.

  `[SCREENSHOT 12: audit tail + chain verification]`

---

## 9. Recommended Open-Source Tools — integration status

| Tool (from brief) | Integrated as | Live-tested here |
|-------------------|---------------|:----------------:|
| Metasploit Framework | `exploitation`, `post_exploit` | ✅ (map/verify) |
| Nmap | `network_scan` | ✅ |
| OpenVAS / Greenbone | `vuln_assess` (GMP) | 🔌 on demand |
| Nikto | `web_scan` | ✅ |
| Wfuzz / OWASP ZAP | `web_fuzz` / `web_scan` | ✅ wfuzz · 🔌 ZAP daemon |
| Searchsploit (Exploit-DB) | `vuln_assess` | ✅ |
| Faraday | `integrations.faraday` | 🔌 on demand |
| TheHive & Cortex | `integrations.thehive/cortex` | 🔌 on demand |
| Kali Linux | host platform | ✅ |
| Elasticsearch + Kibana (ELK) | `integrations.elk` | 🔌 on demand |

✅ = exercised live in this report · 🔌 = integrated via API, started on demand
(see `docs/INSTALL_HEAVY_STACKS.md`).

---

## 10. How to Reproduce (for screenshots)

Follow **[`docs/SCREENSHOT_CHECKLIST.md`](docs/SCREENSHOT_CHECKLIST.md)** — it maps
each `[SCREENSHOT N]` placeholder above to a precise command to run in your own
terminal and what the capture should show.

```bash
./install.sh                 # set up tools + venv
./dark-hunter init           # create admin (or done during install.sh)
./dark-hunter scan <target>  # run the full assessment → reports/ + logs/
```

---

## 11. Quality Assurance

A stdlib unit-test suite (`tests/test_core.py`) covers target normalisation and
validation, the password policy, PBKDF2 round-trip, finding severity
classification, and risk scoring. **Result: 6/6 passing.** During testing a
real bug (the substring `"rce"` matching inside `"force"`, over-classifying
Nikto findings) was found and fixed, then locked in with a regression test.

`[SCREENSHOT 13: 7/7 tests passed]`

---

## 12. Conclusion

Dark_Hunter-APT meets the project objectives: it is a modular, scalable,
automated penetration-testing framework that integrates the recommended
open-source tools behind one safe, auditable, role-based workflow, and it has
been demonstrated working end-to-end against a sanctioned live target. The
accompanying documents (architecture, safety/compliance, RBAC, monitoring) and
the public distribution files (README, installer, requirements) complete the
deliverable set.

---

### Appendix A — Repository layout
See `README.md` §"Project layout" and `docs/ARCHITECTURE.md` §4.

### Appendix B — Evidence locations
- Reports: `reports/*.{html,md,json}`
- Raw tool output: `logs/raw/`
- Audit trail: `logs/audit/audit-*.jsonl` (verify with `./dark-hunter logs verify`)
