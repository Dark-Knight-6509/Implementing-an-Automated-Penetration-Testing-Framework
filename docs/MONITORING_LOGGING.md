# Dark_Hunter-APT — Monitoring & Logging Guide

**Document:** Deliverable 6 — Monitoring & Logging (Tracking and Auditing)
**Version:** 1.0.0

---

## 1. Why this matters

Accountability is a first-class feature. Every security-relevant action —
logins, each tool invocation, report generation —
produces a durable, tamper-evident record answering **who** did **what**, to
**which target**, **when**, and with **what result**.

---

## 2. What gets logged

Dark_Hunter-APT writes three complementary streams under `logs/`:

| Stream | Path | Format | Purpose |
|--------|------|--------|---------|
| **Audit trail** | `logs/audit/audit-YYYYMMDD.jsonl` | JSON-Lines, hash-chained | Authoritative accountability record |
| **Human log** | `logs/audit/dark_hunter.log` | text | Easy reading / grep |
| **Raw evidence** | `logs/raw/<ts>_<name>.<ext>` | raw tool output | Proof behind each finding (nmap XML, nikto txt, msf output…) |

### Audit event schema
```json
{
  "ts": "2026-10-06T06:50:41.123456Z",
  "host": "kali",
  "pid": 12345,
  "actor": "bob",
  "action": "scan.network.done",
  "target": "scanme.nmap.org",
  "result": "success",
  "severity": "info",
  "detail": {"live_hosts": 1, "findings": 4},
  "_prev": "<sha256 of previous event>",
  "_hash": "<sha256 of this event>"
}
```

### Representative actions
`auth.login`, `auth.user.create`, `auth.user.roles`, `auth.mfa.enroll`,
`authz.operator_asserts`, `assessment.start`, `tool.exec`,
`scan.network.done`, `scan.vuln.done`, `scan.web.done`, `exploit.done`,
`report.generate`, `integration.push`, `assessment.done`, `assessment.abort`.

---

## 3. Tamper-evidence (hash chain)

Each audit event stores `_prev` (the previous event's hash) and `_hash`
(SHA-256 over `_prev` + this record). Editing, inserting or deleting any record
breaks the chain at that point, which `logs verify` detects.

```bash
./dark-hunter logs verify
# ✓ audit chain intact (34 events)        ← verified during live testing
```

> This provides *detection* of tampering by anyone without write access to the
> whole subsequent chain. For stronger guarantees, ship events off-box in real
> time (see ELK, below) and/or periodically sign the day's final hash.

---

## 4. Activity monitoring (accountability at run time)

Monitoring is not only after-the-fact:

- each run records an `authz.operator_asserts` event (the operator is
  responsible for authorization) plus the target and phases;
- every `tool.exec` records the exact command line executed, so the full set of
  actions taken against a target can be reconstructed and reviewed;
- disruptive techniques that are refused by the non-destructive controls are
  logged, so attempts to use them are visible.

Watch activity live:
```bash
./dark-hunter logs tail --n 40          # last 40 audit events
tail -f logs/audit/dark_hunter.log      # follow the human log
```

---

## 5. Centralized logging with the ELK stack

For teams, ship findings (and optionally audit events) to Elasticsearch and
visualise in Kibana. Enable in `config.yaml`:

```yaml
integrations:
  elk:
    enabled: true
    url: "http://127.0.0.1:9200"
    index: "dark-hunter"
    username: "elastic"
    password_env: "DH_ELK_PASS"
```
```bash
export DH_ELK_PASS='…'
./dark-hunter scan <target>     # findings are bulk-indexed to the 'dark-hunter' index
```

Then in **Kibana**:
1. Create a data view on `dark-hunter*`.
2. Build dashboards: findings by `severity`, by `source`, by `target`, over time
   (`@timestamp`); a table of top `risk_score`; a map of engagements by `run_id`.

To forward the **audit trail** too, point Filebeat at
`logs/audit/audit-*.jsonl` (JSON input) → Elasticsearch, giving you a central,
searchable, off-box copy that also strengthens tamper-evidence.

See `INSTALL_HEAVY_STACKS.md` for standing up ELK.

---

## 6. Retention & privacy

- Logs, raw output and reports contain sensitive data — apply your retention and
  data-classification policy; restrict read access.
- Rotate/`audit-YYYYMMDD.jsonl` is already per-day; archive and compress old days.
- When retention expires, dispose of artefacts securely.
- `.gitignore` keeps all of `logs/` and `reports/` out of version control.

---

## 7. Quick reference

| Task | Command |
|------|---------|
| Verify audit integrity | `./dark-hunter logs verify` |
| View recent events | `./dark-hunter logs tail --n 50` |
| View a specific day | `./dark-hunter logs tail --date 20261006` |
| Follow human log | `tail -f logs/audit/dark_hunter.log` |
| Find raw evidence for a finding | open the `raw_ref` path shown in the report |
| Centralize logs | enable `integrations.elk` + Filebeat on `logs/audit/*.jsonl` |
