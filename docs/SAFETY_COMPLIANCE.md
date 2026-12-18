# Dark_Hunter-APT — Safety & Compliance Guidelines

**Document:** Deliverable 3 — Safety & Compliance (Legal, Ethical, Permission Workflows)
**Version:** 1.0.0

---

## 1. Legal Foundations

Penetration testing touches laws that criminalise unauthorized access to
computer systems. Operators **must** have explicit, written authorization for
every asset they test. Relevant statutes include (non-exhaustive):

| Jurisdiction | Law |
|--------------|-----|
| United States | Computer Fraud and Abuse Act (CFAA), 18 U.S.C. § 1030 |
| United Kingdom | Computer Misuse Act 1990 |
| European Union | Directive 2013/40/EU on attacks against information systems; GDPR (for any personal data encountered) |
| India | Information Technology Act, 2000 (§43, §66) |
| Australia | Criminal Code Act 1995 (Cth), Part 10.7 |

> **Golden rule:** *No authorization → no testing.* Authorization must name the
> scope, the time window, the permitted techniques, and the approver.

---

## 2. Ethical Principles (the operator's code)

1. **Authorization first** — never test what you were not explicitly asked to test.
2. **Stay in scope** — do not pivot to systems outside the agreed boundary.
3. **Do no harm** — prefer non-destructive techniques; avoid downtime and data loss.
4. **Protect data** — treat any data encountered as confidential; do not exfiltrate beyond proof-of-concept; honour privacy law.
5. **Least impact** — use the gentlest technique that answers the question.
6. **Full transparency** — log everything; report findings honestly, including failures.
7. **Responsible disclosure** — share findings only with authorized stakeholders.

---

## 3. How the Framework *Enforces* This

Dark_Hunter-APT **takes a URL/IP and runs** — it does not verify your
authorization. You are responsible for having written permission to test the
target. What the framework *does* enforce is **technique-level safety** (it will
not perform disruptive actions by accident) and **accountability** (everything
is logged). These controls are **fail-closed**: a disruptive technique that is
not explicitly and permissibly enabled is refused.

### 3.1 Run flow & legal reminder

```
   scan <target>
       │
       ▼
  ┌──────────────── PRE-FLIGHT (core/scope_guard) ────────────────┐
  │ Is <target> a valid host/IP/CIDR/URL?        else ─► ABORT     │
  │ Log a one-line LEGAL reminder + authz.operator_asserts event   │
  └───────────────────────────────┬────────────────────────────────┘
                                   ▼
                            phases execute (non-destructive by default)
```

On every run the tool records that authorization is the operator's
responsibility and prints:
```
⚠ LEGAL: ensure you are AUTHORIZED to test <target>. Unauthorized testing is illegal.
```
> Operators who need formal, auditable authorization tracking should record it in
> their own engagement paperwork / ticketing system; Dark_Hunter-APT focuses on
> running the assessment and on the technique-safety and logging controls below.

### 3.2 Non-destructive techniques (default)

`safety.non_destructive_mode: true` (default) means:

| Technique | Default behaviour |
|-----------|-------------------|
| Nmap scripts `dos`, `broadcast`, `exploit` | **Refused** |
| Nmap `brute` scripts | Refused unless `--aggressive` + permission |
| Metasploit DoS modules (`dos/`, `denial_of_service`) | **Always refused** (even aggressive) |
| Metasploit exploit modules | **Not fired** — only *mapped* and *verified* with the non-intrusive `check` action |
| Active ZAP scan / Wfuzz | Behind `scan.fuzz`; ZAP active additionally requires `--aggressive` |
| Scan timing | Polite `-T3` by default |

Actual exploitation requires **all** of: the `exploit.aggressive` permission,
`--aggressive`, a vetted module name, and an explicit confirmation token
`EXPLOIT-<target-ip>`. This makes destructive actions impossible to trigger by
accident.

### 3.3 Target validation

`core/scope_guard.py` normalises whatever you type (URL→host, strips ports,
accepts IP/CIDR/hostname) and confirms it is a well-formed target before any
tool runs. Malformed targets abort the run.

---

## 4. Operator Checklist (pre-engagement)

- [ ] Signed Rules of Engagement / authorization letter obtained and filed **(your paperwork — the tool does not store it)**.
- [ ] Target(s) agreed **in writing** with the asset owner.
- [ ] Testing window agreed.
- [ ] Emergency contact and "stop testing" procedure agreed with the client.
- [ ] Data-handling/classification rules understood (where do findings live?).
- [ ] Backups/maintenance windows confirmed with the asset owner (defence in depth).
- [ ] `./dark-hunter doctor` is clean; MFA enrolled for privileged roles.
- [ ] Non-destructive mode confirmed on (unless explicitly authorized otherwise, in writing).

## 5. During the Engagement

- Keep within the agreed window and the targets you were authorized to test.
- Watch the live audit log (`logs tail`) and stop if anything unexpected happens.
- Escalate to the client contact before any action that could affect availability.

## 6. After the Engagement

- Generate and securely deliver the report to authorized stakeholders only.
- Verify the audit chain (`logs verify`) and archive `logs/` + `reports/` per policy.
- Securely dispose of sensitive artefacts when retention expires.
- Support remediation and offer re-testing.

---

## 7. Data Handling

- Reports and raw tool output contain sensitive security information — store,
  transmit and destroy them per your data-classification policy.
- `.gitignore` excludes `logs/`, `reports/` and `config/users.json` from
  version control by default. **Keep it that way.**
- Secrets (API keys, scanner passwords) are read from environment variables and
  are never written to config or logs.

---

*This document is guidance, not legal advice. Consult counsel for your
jurisdiction and engagement.*
