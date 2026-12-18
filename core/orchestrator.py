"""
core.orchestrator
=================
The engine that runs a full assessment end-to-end, wiring the modules together
and enforcing the safety/compliance gates between phases.

Workflow
--------
  pre-flight  -> validate target (host/IP/CIDR/URL) + legal reminder
  discovery   -> network_scan  (nmap)
  vuln        -> vuln_assess   (searchsploit correlation [+ OpenVAS])
  web         -> web_scan      (whatweb, nikto [+ ZAP passive])
              -> web_fuzz      (wfuzz [+ ZAP active])        (opt-in)
  exploit     -> exploitation  (metasploit: map/verify/[exploit])
  post        -> post_exploit  (impact analysis)
  ----------
  prioritize (ML/heuristic) -> integrations push -> report build

Each phase is permission-gated via the RunContext. Findings accumulate and are
passed forward so later phases can build on earlier results.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .context import RunContext
from .scope_guard import normalize_target, is_private
from .reporting import ReportBuilder

from modules.network_scan import NetworkScanModule
from modules.vuln_assess import VulnAssessModule
from modules.web_scan import WebScanModule
from modules.web_fuzz import WebFuzzModule
from modules.exploitation import ExploitationModule
from modules.post_exploit import PostExploitModule
from modules.integrations.platforms import IntegrationManager

try:
    from ml.prioritize import Prioritizer
except Exception:  # pragma: no cover
    Prioritizer = None

DEFAULT_PHASES = ["network", "vuln", "web", "exploit", "post"]


class Orchestrator:
    def __init__(self, config, audit, guard):
        self.cfg = config
        self.audit = audit
        self.guard = guard

    def run_assessment(self, target: str, ctx: RunContext,
                       phases: Optional[List[str]] = None,
                       options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        options = options or {}
        phases = phases or DEFAULT_PHASES
        ctx.run_id = ctx.run_id or uuid.uuid4().hex[:12]
        target_norm = normalize_target(target)

        self.audit.event("assessment.start", actor=ctx.actor, target=target,
                         result="info", detail={"run_id": ctx.run_id, "phases": phases})

        # ---- pre-flight ----
        # The tool takes a URL/IP directly and runs. The only gate is that the
        # target is a syntactically valid host/IP/CIDR/URL. Authorization to
        # test the target is the operator's responsibility.
        decision = self.guard.check_target(target, actor=ctx.actor)
        if not decision.allowed:
            self.audit.event("assessment.abort", actor=ctx.actor, target=target,
                             result="denied", severity="high", detail={"reason": decision.reason})
            raise PermissionError(f"Pre-flight check failed: {decision.reason}")

        self.audit.event("authz.operator_asserts", actor=ctx.actor, target=target,
                         result="info",
                         detail={"note": "authorization is the operator's responsibility"})
        self.audit.warn(f"⚠ LEGAL: ensure you are AUTHORIZED to test {target_norm}. "
                        "Unauthorized testing is illegal.")

        priv = is_private(target)
        self.audit.info(f"Target {target_norm} resolved as "
                        f"{'private/internal' if priv else 'public/external' if priv is False else 'unknown'}.")

        findings: List = []
        service_findings: List = []
        executed: List[str] = []

        # ---- discovery ----
        if "network" in phases and ctx.can("scan.network"):
            self.audit.info("[phase] network discovery & enumeration (nmap)")
            net = NetworkScanModule(ctx)
            nf = net.run(target, options.get("network", {}))
            findings += nf
            service_findings = [f for f in nf if (f.metadata or {}).get("service")]
            executed.append("Network discovery & service enumeration (Nmap)")

        # ---- vulnerability assessment ----
        if "vuln" in phases and ctx.can("scan.vuln"):
            self.audit.info("[phase] vulnerability assessment (searchsploit / OpenVAS)")
            va = VulnAssessModule(ctx)
            opts = dict(options.get("vuln", {}))
            opts["service_findings"] = service_findings
            findings += va.run(target, opts)
            executed.append("Vulnerability assessment (Searchsploit correlation / OpenVAS)")

        # ---- web scanning ----
        looks_web = ("://" in target) or any(
            (f.metadata or {}).get("service") in ("http", "https", "http-proxy")
            for f in service_findings) or options.get("force_web")
        if "web" in phases and looks_web and ctx.can("scan.web"):
            self.audit.info("[phase] web scanning (whatweb, nikto [+ ZAP])")
            ws = WebScanModule(ctx)
            findings += ws.run(target, options.get("web", {}))
            executed.append("Web server/application scanning (WhatWeb, Nikto, OWASP ZAP)")

            if options.get("fuzz") and ctx.can("scan.fuzz"):
                self.audit.info("[phase] web content discovery (wfuzz)")
                wf = WebFuzzModule(ctx)
                findings += wf.run(target, options.get("fuzz_opts", {}))
                executed.append("Web content discovery / fuzzing (Wfuzz)")

        # ---- exploitation ----
        if "exploit" in phases and ctx.can("exploit.run"):
            self.audit.info("[phase] controlled exploitation (metasploit)")
            ex = ExploitationModule(ctx)
            opts = dict(options.get("exploit", {}))
            opts["service_findings"] = service_findings
            findings += ex.run(target, opts)
            executed.append("Controlled exploitation (Metasploit: map/verify"
                            + ("/exploit" if opts.get("do_exploit") else "") + ")")

        # ---- post-exploitation ----
        if "post" in phases and ctx.can("postexploit.run"):
            self.audit.info("[phase] post-exploitation impact analysis")
            pe = PostExploitModule(ctx)
            opts = dict(options.get("post", {}))
            opts["prior_findings"] = list(findings)
            findings += pe.run(target, opts)
            executed.append("Post-exploitation impact analysis")

        # ---- prioritise ----
        if Prioritizer and self.cfg.get("ml.enabled", True):
            findings = Prioritizer(self.cfg, self.audit).prioritize(findings)

        # ---- integrations ----
        integ_results = []
        if ctx.can("integration.push"):
            mgr = IntegrationManager(self.cfg, self.audit)
            integ_results = mgr.push_all(findings, {"run_id": ctx.run_id,
                                                    "engagement": options.get("engagement", "")})

        # ---- report ----
        meta = {
            "engagement": options.get("engagement", ""),
            "actor": ctx.actor, "target": target, "target_slug": target_norm.replace("/", "_"),
            "scope": [target_norm],
            "authorization_ref": options.get("authorization_ref", ""),
            "run_id": ctx.run_id, "phases": executed,
        }
        reports = {}
        if ctx.can("report.generate"):
            reports = ReportBuilder(self.cfg, self.audit).build(findings, meta)

        self.audit.event("assessment.done", actor=ctx.actor, target=target,
                         result="success",
                         detail={"run_id": ctx.run_id, "findings": len(findings),
                                 "reports": {k: str(v) for k, v in reports.items()}})

        return {"run_id": ctx.run_id, "findings": findings, "reports": reports,
                "integrations": integ_results, "phases": executed, "meta": meta}
