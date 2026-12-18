"""
modules.web_scan
================
Phase 2a — Web server & application scanning.

Chains three tools, each optional and degrading gracefully if absent:

* **WhatWeb**  — technology fingerprinting (passive-leaning).
* **Nikto**    — web server misconfiguration / known-issue scanning.
* **OWASP ZAP**— *passive* spider + passive scan, only if a ZAP daemon is
  already reachable on the configured API port (heavy; started on demand).

All three are read-only / non-destructive at the default aggression levels used
here. Active fuzzing/attack lives in :mod:`modules.web_fuzz` behind ``scan.fuzz``.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List
from urllib.parse import urlparse

from .base import BaseModule, Finding, ModuleError


def _as_url(target: str) -> str:
    """Ensure the target is an http(s) URL (default to http:// if bare host)."""
    if "://" in target:
        return target
    return "http://" + target


class WebScanModule(BaseModule):
    name = "web_scan"
    permission = "scan.web"
    phase = "web"

    def run(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        url = _as_url(target)
        host = urlparse(url).hostname or target
        findings: List[Finding] = []

        if options.get("whatweb", True) and self.tool_available(self.tool_bin("whatweb", "whatweb")):
            findings += self._whatweb(url, host)
        if options.get("nikto", True) and self.tool_available(self.tool_bin("nikto", "nikto")):
            findings += self._nikto(url, host, options)
        if options.get("zap", False):
            findings += self._zap_passive(url, host, options)

        self.audit.event("scan.web.done", actor=self.ctx.actor, target=url,
                         result="success", detail={"findings": len(findings)})
        return findings

    # ------------------------------------------------------------------ WhatWeb
    def _whatweb(self, url: str, host: str) -> List[Finding]:
        binary = self.tool_bin("whatweb", "whatweb")
        aggr = "3" if self.ctx.aggressive else "1"     # 1 = stealthy, 3 = thorough
        res = self.run_tool([binary, "--color=never", "-a", aggr, url],
                            timeout=300, raw_name=f"whatweb_{host}")
        summary = res.stdout.strip() or res.stderr.strip()
        if not summary:
            return []
        return [Finding(
            title=f"Web technology fingerprint: {host}",
            target=host, severity="info", source="whatweb",
            description="Technology stack identified by WhatWeb. Exposed version strings "
                        "can aid an attacker in matching known exploits.",
            evidence=summary[:1500],
            remediation="Suppress unnecessary version banners (Server/X-Powered-By headers) and "
                        "keep identified components patched.",
            raw_ref=str(res.raw_path or ""),
        )]

    # -------------------------------------------------------------------- Nikto
    def _nikto(self, url: str, host: str, options: Dict[str, Any]) -> List[Finding]:
        binary = self.tool_bin("nikto", "nikto")
        cmd = [binary, "-h", url, "-ask", "no", "-nointeractive",
               "-maxtime", str(options.get("nikto_maxtime", "180s"))]
        res = self.run_tool(cmd, timeout=int(options.get("timeout", 900)),
                            raw_name=f"nikto_{host}")
        findings: List[Finding] = []
        for line in res.stdout.splitlines():
            line = line.strip()
            if not line.startswith("+ "):
                continue
            msg = line[2:].strip()
            # Skip pure banner/informational preamble lines.
            if msg.lower().startswith(("target ip", "target hostname", "target port",
                                       "start time", "end time", "server:", "host(s) tested")):
                continue
            sev = self._nikto_severity(msg)
            findings.append(Finding(
                title=f"Nikto: {msg[:80]}",
                target=host, severity=sev, source="nikto",
                description=msg,
                evidence=line,
                remediation="Review the referenced issue; apply vendor guidance, remove default "
                            "files, and harden server configuration/headers.",
                cve=re.findall(r"CVE-\d{4}-\d{4,7}", msg),
                raw_ref=str(res.raw_path or ""),
            ))
        if not findings:
            findings.append(Finding(
                title=f"Nikto completed: no notable issues on {host}",
                target=host, severity="info", source="nikto",
                description="Nikto finished without reporting notable findings.",
                evidence=(res.stdout[-800:] if res.stdout else res.stderr[-400:]),
                raw_ref=str(res.raw_path or ""),
            ))
        return findings

    # Word-boundary matched to avoid false hits (e.g. "rce" inside "force").
    _HIGH_RE = re.compile(r"\b(sql injection|sqli|rce|remote code execution|"
                          r"command execution|command injection|directory traversal|"
                          r"path traversal|traversal|shellshock|exploit|lfi|rfi)\b")
    _MED_RE = re.compile(r"\b(xss|cross[- ]site|cve-\d|outdated|osvdb|default file|"
                         r"backup|phpinfo|admin|disclosure|injection)\b")
    _LOW_RE = re.compile(r"\b(header|cookie|clickjack|x-frame|x-content-type|hsts|"
                         r"\btrace\b|multiviews|mod_negotiation|autoindex|etag)\b")

    @classmethod
    def _nikto_severity(cls, msg: str) -> str:
        low = msg.lower()
        if "../" in low or cls._HIGH_RE.search(low):
            return "high"
        if cls._MED_RE.search(low):
            return "medium"
        if cls._LOW_RE.search(low):
            return "low"
        return "info"

    # ---------------------------------------------------------------- ZAP (API)
    def _zap_passive(self, url: str, host: str, options: Dict[str, Any]) -> List[Finding]:
        """Use a *running* ZAP daemon's REST API for a spider + passive scan."""
        try:
            import requests
        except ImportError:
            self.audit.warn("ZAP requested but 'requests' is not installed; skipping.")
            return []
        port = int(self.cfg.get("tools.zap.api_port", 8090))
        api_key = options.get("zap_api_key", "")
        base = f"http://127.0.0.1:{port}"

        def api(path, **params):
            if api_key:
                params["apikey"] = api_key
            r = requests.get(f"{base}/JSON/{path}/", params=params, timeout=30)
            r.raise_for_status()
            return r.json()

        try:
            api("core/view/version")       # reachability probe
        except Exception as e:
            self.audit.warn(f"ZAP daemon not reachable on {base} ({e}); skipping ZAP. "
                            f"Start it with: zaproxy -daemon -port {port}")
            return []

        findings: List[Finding] = []
        try:
            scan_id = api("spider/action/scan", url=url).get("scan")
            deadline = time.time() + int(options.get("zap_spider_timeout", 180))
            while time.time() < deadline:
                st = api("spider/view/status", scanId=scan_id).get("status", "0")
                if int(st) >= 100:
                    break
                time.sleep(3)
            # passive scan drains automatically; give it a moment.
            time.sleep(5)
            alerts = api("core/view/alerts", baseurl=url).get("alerts", [])
            sev_map = {"High": "high", "Medium": "medium", "Low": "low",
                       "Informational": "info"}
            for a in alerts:
                findings.append(Finding(
                    title=f"ZAP: {a.get('alert', 'alert')}",
                    target=host, severity=sev_map.get(a.get("risk", "Informational"), "info"),
                    source="owasp-zap",
                    description=a.get("description", "")[:1000],
                    evidence=f"{a.get('url', url)}  param={a.get('param', '')}",
                    remediation=a.get("solution", "")[:1000],
                    cve=[], references=[r for r in [a.get("reference", "")] if r],
                    metadata={"pluginId": a.get("pluginId"), "cweid": a.get("cweid")},
                ))
        except Exception as e:
            self.audit.warn(f"ZAP scan error: {e}")
        return findings
