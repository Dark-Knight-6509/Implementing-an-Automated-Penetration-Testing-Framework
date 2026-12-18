"""
scripts.example_custom_check
============================
Template for a **custom test script** (the framework's extensibility point).

A custom module subclasses :class:`modules.base.BaseModule`, declares the
permission it needs, and returns a list of :class:`modules.base.Finding`. It
automatically inherits the safe subprocess runner, audit logging, raw-evidence
capture, and the shared Finding schema — so your check slots into prioritisation,
reporting and integrations for free.

This example does a dependency-free HTTP security-header check. Run it standalone:

    source .venv/bin/activate
    python scripts/example_custom_check.py http://scanme.nmap.org
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules.base import BaseModule, Finding

_RECOMMENDED_HEADERS = {
    "content-security-policy": "medium",
    "strict-transport-security": "medium",
    "x-content-type-options": "low",
    "x-frame-options": "low",
    "referrer-policy": "low",
}


class SecurityHeaderCheck(BaseModule):
    name = "custom_security_headers"
    permission = "scan.web"
    phase = "web"

    def run(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        import requests  # part of requirements.txt
        url = target if "://" in target else "http://" + target
        host = urlparse(url).hostname or target
        try:
            resp = requests.get(url, timeout=15, allow_redirects=True)
        except Exception as e:
            return [Finding(title=f"Custom header check failed for {host}",
                            target=host, severity="info", source=self.name,
                            description=str(e))]
        present = {k.lower() for k in resp.headers}
        findings: List[Finding] = []
        for header, sev in _RECOMMENDED_HEADERS.items():
            if header not in present:
                findings.append(Finding(
                    title=f"Missing security header: {header}",
                    target=host, severity=sev, source=self.name,
                    description=f"The response from {url} does not set '{header}'.",
                    evidence=f"HTTP {resp.status_code}; headers present: "
                             f"{', '.join(sorted(present))[:300]}",
                    remediation=f"Configure the server/app to send the '{header}' header.",
                ))
        if not findings:
            findings.append(Finding(title=f"All recommended security headers present on {host}",
                                    target=host, severity="info", source=self.name,
                                    evidence=f"HTTP {resp.status_code}"))
        return findings


# ---- standalone runner (builds a minimal context) -------------------------
if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python scripts/example_custom_check.py <url>")
    from core.config import load_config
    from core.logging_engine import AuditLogger
    from core.scope_guard import ScopeGuard
    from core.context import RunContext

    cfg = load_config()
    audit = AuditLogger(cfg.path("logging.audit_dir"), raw_dir=cfg.path("logging.raw_dir"))
    ctx = RunContext(config=cfg, audit=audit, guard=ScopeGuard(cfg, audit),
                     actor="cli", permissions=["scan.web"])
    for f in SecurityHeaderCheck(ctx).run(sys.argv[1], {}):
        print(f"[{f.severity.upper():7}] {f.title}")
