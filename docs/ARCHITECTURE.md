# Dark_Hunter-APT — Framework Architecture Document

**Document:** Deliverable 1 — Framework Architecture
**Version:** 1.0.0
**Status:** Final

---

## 1. Purpose & Scope

Dark_Hunter-APT is a modular, automated penetration-testing framework that
orchestrates best-of-breed open-source security tools behind a single, safe,
auditable, role-based workflow. It automates the full assessment lifecycle —
**discovery → vulnerability assessment → web testing → controlled exploitation →
post-exploitation impact analysis → prioritisation → reporting** — while
enforcing legal/ethical guardrails (non-destructive defaults, a legal reminder)
and full accountability (RBAC + tamper-evident audit logging).

This document describes the architecture, the module responsibilities, the data
flow, and the scalability model.

---

## 2. Design Principles

| Principle | How it is realised |
|-----------|--------------------|
| **Modular** | Each capability is a self-contained module with a common `BaseModule` contract; adding a tool = adding one module. |
| **Safe by default** | `non_destructive_mode` is on by default; destructive techniques (DoS/brute/exploit) are fail-closed unless explicitly, permissibly enabled. |
| **Auditable** | Every action is written to a SHA-256 hash-chained audit log; raw tool output is preserved as evidence. |
| **Least privilege** | RBAC gates every action; roles map to explicit permissions. |
| **Scalable** | Target-agnostic (single host → CIDR → enterprise); heavy engines are decoupled and started on demand. |
| **Tool-agnostic normalisation** | Every tool's output is normalised into one `Finding` schema, so reporting/ML/integrations are tool-independent. |

---

## 3. High-Level Architecture

```
                         ┌──────────────────────────────────────────────┐
                         │                 OPERATOR (CLI)                │
                         │        python dark_hunter.py <command>        │
                         └───────────────┬───────────────────────────────┘
                                         │  authenticate (login + MFA)
                                         ▼
          ┌───────────────────────────────────────────────────────────────────┐
          │                         CORE  (control plane)                       │
          │                                                                     │
          │  auth/RBAC               scope_guard    logging        config      │
          │  (login,                 (target valid  (hash-chain    (yaml,      │
          │   roles,                  + non-destruct audit +        paths,      │
          │   MFA)                    enforcement)   raw evidence)  secrets)    │
          │                                                                     │
          │                     ┌───────────────────────┐                       │
          │                     │     ORCHESTRATOR       │  run_assessment()     │
          │                     │  (phase sequencing +   │                       │
          │                     │   gating + dataflow)   │                       │
          │                     └───────────┬───────────┘                       │
          └─────────────────────────────────┼───────────────────────────────────┘
                                             │  RunContext (actor, perms, scope)
                 ┌───────────────────────────┼───────────────────────────────┐
                 ▼              ▼             ▼             ▼          ▼        ▼
          ┌───────────┐ ┌─────────────┐ ┌──────────┐ ┌──────────┐ ┌────────┐ ┌──────────┐
          │ network_  │ │ vuln_assess │ │ web_scan │ │ web_fuzz │ │exploit-│ │ post_    │
          │ scan      │ │ searchsploit│ │ whatweb  │ │ wfuzz    │ │ation   │ │ exploit  │
          │ (nmap)    │ │ + OpenVAS   │ │ nikto/zap│ │ zap act. │ │ (msf)  │ │ (impact) │
          └─────┬─────┘ └──────┬──────┘ └────┬─────┘ └────┬─────┘ └───┬────┘ └────┬─────┘
                └──────────────┴─────────────┴────────────┴───────────┴──────────┘
                                             │  List[Finding]  (normalised schema)
                                             ▼
                       ┌───────────────────────────────────────┐
                       │   ml.prioritize  (risk score 0–100)    │
                       └───────────────────┬───────────────────┘
                                           ▼
            ┌──────────────────────────────┴───────────────────────────────┐
            ▼                                                                ▼
   ┌──────────────────┐                                          ┌────────────────────┐
   │   reporting       │  HTML / MD / JSON                        │   integrations      │
   │   (deliverable)   │                                          │  Faraday · TheHive  │
   └──────────────────┘                                          │  Cortex · ELK       │
                                                                  └────────────────────┘
```

---

## 4. Module Descriptions

### 4.1 Core (control plane) — `core/`

| Module | Responsibility |
|--------|----------------|
| `config.py` | Loads `config.yaml`/`roles.yaml`, resolves paths, reads secrets from env. |
| `auth.py` | User store, PBKDF2 password hashing, password policy, lockout, TOTP MFA (PyOTP) enrol/verify, RBAC permission checks. |
| `totp_mfa.py` | Renders the enrolment `otpauth://` URI as a terminal QR code (via `qrcode`) for authenticator apps. |
| `scope_guard.py` | Target normalisation/validation + non-destructive technique enforcement (DoS/brute/exploit refused unless explicitly enabled). |
| `logging_engine.py` | Human log + append-only **hash-chained** JSON audit trail; raw evidence capture; chain verification. |
| `context.py` | `RunContext` — the per-run object carrying operator, permissions, aggressive flag. |
| `orchestrator.py` | Sequences phases, enforces gates between them, threads findings forward, triggers prioritisation/integrations/reporting. |
| `reporting.py` | Renders findings into HTML, Markdown and JSON deliverables, each finding linked to its raw evidence file. |

### 4.2 Testing modules — `modules/`

| Module | Phase | Tools | Output |
|--------|-------|-------|--------|
| `network_scan.py` | Discovery | **Nmap** | Live hosts, open ports, service/version banners |
| `vuln_assess.py` | Vuln assessment | **Searchsploit**, **OpenVAS/GVM** | Banner→exploit correlation; full NVT scan results |
| `web_scan.py` | Web | **WhatWeb**, **Nikto**, **OWASP ZAP** (passive) | Tech fingerprint, server issues, passive alerts |
| `web_fuzz.py` | Web | **Wfuzz**, **ZAP** (active) | Discovered resources/endpoints, active alerts |
| `exploitation.py` | Exploitation | **Metasploit** | Candidate modules → `check` verification → gated exploit |
| `post_exploit.py` | Post-exploitation | **Metasploit** post | Impact analysis; read-only enumeration (if session) |

### 4.3 Supporting subsystems

| Module | Responsibility |
|--------|----------------|
| `ml/prioritize.py` | Risk scoring: transparent heuristic (default) or optional scikit-learn model. |
| `modules/integrations/platforms.py` | Soft-fail push of findings to Faraday, TheHive, Cortex and ELK. |
| `modules/base.py` | `Finding` schema + `BaseModule` (tool checks, guarded subprocess runner, audit hooks). |

---

## 5. Data Flow

1. **Authenticate** → operator logs in; `RunContext` is built with their permissions.
2. **Pre-flight** → `scope_guard.check_target()` validates the target is a well-formed host/IP/CIDR/URL and logs a legal reminder; invalid targets abort the run.
3. **Phase execution** → each enabled, *permitted* module runs via `BaseModule.run_tool()`, which audits the exact command and stores raw output.
4. **Normalisation** → every module returns `List[Finding]` (one schema for all tools).
5. **Prioritisation** → findings get a 0–100 `risk_score` and are sorted.
6. **Fan-out** → findings are pushed to enabled integrations and rendered into reports.
7. **Accountability** → each step emits a hash-chained audit event.

The **Finding** schema (normalisation contract):
```
title · target · severity · source · description · evidence · remediation
cvss · cve[] · references[] · raw_ref · risk_score · metadata · id · timestamp
```

---

## 6. Scalability

Dark_Hunter-APT is designed to scale from a single host to an enterprise range:

- **Target abstraction** — a target may be an IP, a **CIDR** (`10.0.0.0/24`), a
  hostname, or a URL. Nmap handles range expansion natively; discovery feeds the
  later phases per live host.
- **Phase selection** — operators run only the phases they need
  (`--phases network,vuln`), keeping large sweeps light.
- **Decoupled heavy engines** — OpenVAS, ELK, TheHive/Cortex and Faraday run as
  independent services reached over their APIs; they are started on demand and
  can live on separate, larger hosts, so the orchestrator stays lightweight.
- **Bounded, polite defaults** — timing templates, bounded wordlists and
  timeouts keep scans within safe resource/network budgets; raise them for
  dedicated infrastructure.
- **Stateless runs + machine-readable output** — every run is identified by a
  `run_id` and emits JSON, enabling parallel runs and **CI/CD** pipeline
  integration (gate a build on findings).
- **Horizontal model** — because modules shell out to standard tools and
  normalise output, additional worker hosts can run the CLI against partitioned
  scopes and ship findings to a shared ELK/Faraday back end.

### Deployment tiers
| Environment | Recommended setup |
|-------------|-------------------|
| **Small / lab** | Single Kali host; heuristic prioritiser; reports on disk. |
| **Team** | Shared ELK + Faraday back end; OpenVAS on a dedicated scanner host; RBAC with MFA. |
| **Enterprise / CI** | CLI workers per network segment; central ELK/TheHive; results gate CI pipelines; trained ML model. |

---

## 7. Technology Stack

- **Language:** Python 3.8+ (tested on 3.14). Core security path uses only the
  standard library (PBKDF2, hashlib, subprocess) — no compiled dependencies.
- **CLI/UX:** `rich`; **config:** `PyYAML`; **APIs:** `requests`; **MFA:** `pyotp`; **MFA QR:** `qrcode`.
- **Optional:** `python-gvm` (OpenVAS), `scikit-learn`+`joblib` (ML model).
- **External tools:** Nmap, Nikto, WhatWeb, Wfuzz, Searchsploit (Exploit-DB),
  OWASP ZAP, Metasploit Framework, OpenVAS/Greenbone.

---

## 8. Security of the Framework Itself

- Password hashes and MFA seeds stored in `config/users.json` (mode `0600`).
- No secrets in config files — only environment-variable **names** are stored.
- Subprocess calls never use a shell (`shell=False`, argument lists) — no command injection.
- The audit log is hash-chained; `logs verify` detects any mid-stream tampering.
- `.gitignore` excludes all runtime secrets, logs and reports.

---

*See also: `SAFETY_COMPLIANCE.md`, `AUTH_RBAC.md`, `MONITORING_LOGGING.md`,
`INSTALL_HEAVY_STACKS.md`.*
