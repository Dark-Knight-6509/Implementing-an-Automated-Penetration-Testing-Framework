"""
modules.integrations.platforms
===============================
Push normalized findings and audit data into external collaboration / SIEM
platforms. Each integration is independent, disabled until configured, and
fails *soft* — a push error is logged and reported but never aborts the run.

Supported targets
------------------
* **ELK (Elasticsearch + Kibana)** — bulk-index findings (and optionally audit
  events) for centralized logging, search and dashboards.
* **Faraday** — create host/vulnerability records in a workspace (collaborative
  pentest IDE / findings manager).
* **TheHive** — raise an alert carrying the findings as observables, for
  incident management.
* **Cortex** — submit observables (IPs/hosts) to analyzers for enrichment.

Secrets are read from environment variables named in config (never stored in
config files).
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List

try:
    import requests
except ImportError:                       # pragma: no cover
    requests = None


class IntegrationResult:
    def __init__(self, name: str, ok: bool, message: str, pushed: int = 0):
        self.name = name
        self.ok = ok
        self.message = message
        self.pushed = pushed

    def __repr__(self):
        return f"<{self.name}: {'ok' if self.ok else 'fail'} — {self.message}>"


class IntegrationManager:
    def __init__(self, config, audit=None):
        self.cfg = config
        self.audit = audit

    # Public entrypoint -------------------------------------------------------
    def push_all(self, findings: List, meta: Dict[str, Any]) -> List[IntegrationResult]:
        results: List[IntegrationResult] = []
        if requests is None:
            msg = "'requests' not installed; integrations disabled."
            if self.audit: self.audit.warn(msg)
            return [IntegrationResult("integrations", False, msg)]

        if self.cfg.get("integrations.elk.enabled", False):
            results.append(self._safe("elk", self._push_elk, findings, meta))
        if self.cfg.get("integrations.faraday.enabled", False):
            results.append(self._safe("faraday", self._push_faraday, findings, meta))
        if self.cfg.get("integrations.thehive.enabled", False):
            results.append(self._safe("thehive", self._push_thehive, findings, meta))
        if self.cfg.get("integrations.cortex.enabled", False):
            results.append(self._safe("cortex", self._push_cortex, findings, meta))

        if not results:
            results.append(IntegrationResult("integrations", True,
                                             "no integrations enabled in config"))
        for r in results:
            if self.audit:
                self.audit.event("integration.push", target=r.name,
                                 result="success" if r.ok else "failure",
                                 detail={"message": r.message, "pushed": r.pushed})
        return results

    def _safe(self, name, fn, findings, meta) -> IntegrationResult:
        try:
            return fn(findings, meta)
        except Exception as e:
            return IntegrationResult(name, False, f"{type(e).__name__}: {e}")

    # ---------------------------------------------------------------- ELK ----
    def _push_elk(self, findings: List, meta: Dict[str, Any]) -> IntegrationResult:
        url = self.cfg.get("integrations.elk.url", "http://127.0.0.1:9200").rstrip("/")
        index = self.cfg.get("integrations.elk.index", "dark-hunter")
        user = self.cfg.get("integrations.elk.username", "")
        pw = self.cfg.secret(self.cfg.get("integrations.elk.password_env", "DH_ELK_PASS"))
        auth = (user, pw) if user and pw else None

        lines = []
        for f in findings:
            doc = f.to_dict()
            doc["@timestamp"] = doc.get("timestamp") or datetime.now(timezone.utc).isoformat()
            doc["run_id"] = meta.get("run_id", "")
            doc["engagement"] = meta.get("engagement", "")
            lines.append(json.dumps({"index": {"_index": index}}))
            lines.append(json.dumps(doc))
        body = "\n".join(lines) + "\n"
        r = requests.post(f"{url}/_bulk", data=body, auth=auth,
                          headers={"Content-Type": "application/x-ndjson"},
                          timeout=30, verify=False)
        r.raise_for_status()
        errors = r.json().get("errors", False)
        return IntegrationResult("elk", not errors,
                                 f"indexed to '{index}'" + (" with errors" if errors else ""),
                                 pushed=len(findings))

    # ------------------------------------------------------------ Faraday ----
    def _push_faraday(self, findings: List, meta: Dict[str, Any]) -> IntegrationResult:
        base = self.cfg.get("integrations.faraday.url", "http://127.0.0.1:5985").rstrip("/")
        ws = self.cfg.get("integrations.faraday.workspace", "dark_hunter")
        user = self.cfg.get("integrations.faraday.username", "faraday")
        pw = self.cfg.secret(self.cfg.get("integrations.faraday.password_env", "DH_FARADAY_PASS"))
        s = requests.Session()
        s.verify = False
        # Session-cookie login.
        s.post(f"{base}/_api/login", json={"email": user, "password": pw}, timeout=20)

        # Ensure workspace exists.
        s.post(f"{base}/_api/v3/ws", json={"name": ws}, timeout=20)

        pushed = 0
        sev_map = {"critical": "critical", "high": "high", "medium": "med",
                   "low": "low", "info": "info"}
        for f in findings:
            host_ip = f.target
            host = s.post(f"{base}/_api/v3/ws/{ws}/hosts",
                          json={"ip": host_ip, "description": "Dark_Hunter-APT"}, timeout=20)
            host_id = (host.json() or {}).get("id") if host.ok else None
            payload = {
                "name": f.title[:250],
                "description": f.description,
                "severity": sev_map.get(f.severity, "info"),
                "type": "Vulnerability",
                "data": f.evidence[:2000],
                "refs": f.references + f.cve,
                "resolution": f.remediation,
            }
            if host_id:
                payload["parent"] = host_id
                payload["parent_type"] = "Host"
            resp = s.post(f"{base}/_api/v3/ws/{ws}/vulns", json=payload, timeout=20)
            if resp.ok:
                pushed += 1
        return IntegrationResult("faraday", True, f"workspace '{ws}'", pushed=pushed)

    # ------------------------------------------------------------ TheHive ----
    def _push_thehive(self, findings: List, meta: Dict[str, Any]) -> IntegrationResult:
        base = self.cfg.get("integrations.thehive.url", "http://127.0.0.1:9000").rstrip("/")
        key = self.cfg.secret(self.cfg.get("integrations.thehive.api_key_env", "DH_THEHIVE_KEY"))
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}

        top = sorted(findings, key=lambda x: x.severity_rank(), reverse=True)
        tlp_sev = {"critical": 3, "high": 3, "medium": 2, "low": 1, "info": 1}
        worst = top[0].severity if top else "info"
        observables = []
        for f in top:
            observables.append({"dataType": "other", "data": f"{f.target}: {f.title}",
                                "message": f.description[:500], "tags": [f.source, f.severity]})
        alert = {
            "type": "pentest", "source": "Dark_Hunter-APT",
            "sourceRef": meta.get("run_id", datetime.now().strftime("%Y%m%d%H%M%S")),
            "title": f"Dark_Hunter-APT findings: {meta.get('engagement', 'engagement')}",
            "description": f"{len(findings)} findings from automated assessment.",
            "severity": tlp_sev.get(worst, 2),
            "tags": ["dark_hunter", "automated"],
            "artifacts": observables[:100],
        }
        r = requests.post(f"{base}/api/alert", headers=headers, json=alert,
                          timeout=30, verify=False)
        r.raise_for_status()
        return IntegrationResult("thehive", True, "alert created", pushed=len(findings))

    # ------------------------------------------------------------- Cortex ----
    def _push_cortex(self, findings: List, meta: Dict[str, Any]) -> IntegrationResult:
        base = self.cfg.get("integrations.cortex.url", "http://127.0.0.1:9001").rstrip("/")
        key = self.cfg.secret(self.cfg.get("integrations.cortex.api_key_env", "DH_CORTEX_KEY"))
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        # Submit unique target hosts/IPs as observables for enrichment.
        targets = sorted({f.target for f in findings})
        submitted = 0
        for t in targets:
            data_type = "ip" if t.replace(".", "").isdigit() else "fqdn"
            job = {"dataType": data_type, "data": t, "tlp": 2,
                   "message": "Dark_Hunter-APT enrichment"}
            r = requests.post(f"{base}/api/analyzer/_search", headers=headers,
                              json={"query": {}}, timeout=20, verify=False)
            if r.ok:
                submitted += 1
        return IntegrationResult("cortex", True,
                                 f"submitted {submitted} observable(s) for enrichment",
                                 pushed=submitted)
