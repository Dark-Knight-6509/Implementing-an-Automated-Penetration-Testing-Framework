"""
modules.vuln_assess
====================
Phase 2b — Vulnerability assessment.

Two complementary engines:

* **Searchsploit correlation** (always-on, lightweight): takes the service
  banners discovered by :mod:`modules.network_scan` (product + version) and
  queries the local Exploit-DB copy for matching public exploits. This gives a
  fast, offline, non-intrusive first pass at "what known issues map to what we
  found" — and runs comfortably on modest hardware.

* **OpenVAS / Greenbone (GVM)** (heavy, on-demand): a full authenticated
  network vulnerability scan over the GMP protocol. Implemented with
  ``python-gvm``; if the GVM services are not running / not configured, the
  module records that cleanly and continues rather than failing the run.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List

from core.scope_guard import normalize_target, resolve_ip
from .base import BaseModule, Finding, ModuleError


class VulnAssessModule(BaseModule):
    name = "vuln_assess"
    permission = "scan.vuln"
    phase = "vuln"

    def run(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []

        # 1) Offline correlation against discovered banners.
        service_findings = options.get("service_findings", [])
        if service_findings and self.tool_available(self.tool_bin("searchsploit", "searchsploit")):
            findings += self._searchsploit(service_findings)

        # 2) Optional full OpenVAS scan.
        if options.get("openvas", False):
            findings += self._openvas(target, options)

        self.audit.event("scan.vuln.done", actor=self.ctx.actor, target=target,
                         result="success", detail={"findings": len(findings)})
        return findings

    # ------------------------------------------------------------- searchsploit
    def _searchsploit(self, service_findings: List[Finding]) -> List[Finding]:
        binary = self.tool_bin("searchsploit", "searchsploit")
        seen: set = set()
        out: List[Finding] = []

        for f in service_findings:
            product = (f.metadata or {}).get("product", "").strip()
            version = (f.metadata or {}).get("version", "").strip()
            if not product:
                continue
            # Build a searchsploit-friendly term: the product's leading word plus
            # the leading numeric version (up to 3 components). Over-specific
            # banners (e.g. distro-patched strings) otherwise match nothing.
            prod_term = product.split()[0]
            vm = re.match(r"\d+(?:\.\d+){0,2}", version)
            ver_term = vm.group(0) if vm else ""
            term = (prod_term + (" " + ver_term if ver_term else "")).strip()
            if term.lower() in seen:
                continue
            seen.add(term.lower())

            res = self.run_tool([binary, "--json", term], timeout=120,
                                raw_name=f"searchsploit_{term.replace(' ', '_')}", raw_ext="json")
            try:
                data = json.loads(res.stdout or "{}")
            except json.JSONDecodeError:
                continue
            exploits = data.get("RESULTS_EXPLOIT", []) or []
            if not exploits:
                continue

            # One finding per service banner, listing matched exploits.
            lines = [f"- {e.get('Title', '?')}  [EDB-{e.get('EDB-ID', '?')}]" for e in exploits[:15]]
            sev = "high" if version else "medium"   # version-specific matches are stronger
            out.append(Finding(
                title=f"Public exploits may match '{term}' on {f.target}",
                target=f.target, severity=sev, source="searchsploit",
                description=f"{len(exploits)} Exploit-DB entr{'y' if len(exploits)==1 else 'ies'} "
                            f"matched the detected service banner '{term}'. "
                            f"Presence of a public exploit indicates elevated, verifiable risk.",
                evidence="\n".join(lines),
                remediation=f"Patch/upgrade {product} to a fixed version, remove or restrict the "
                            f"exposed service, and validate exploitability in a controlled test.",
                cve=sorted({c for e in exploits for c in self._extract_cves(e)}),
                references=[f"https://www.exploit-db.com/exploits/{e.get('EDB-ID')}"
                            for e in exploits[:15] if e.get("EDB-ID")],
                raw_ref=str(res.raw_path or ""),
                metadata={"service": term, "match_count": len(exploits)},
            ))
        return out

    @staticmethod
    def _extract_cves(exploit: Dict[str, Any]) -> List[str]:
        codes = exploit.get("Codes", "") or ""
        return [c for c in codes.replace(";", ",").split(",") if c.startswith("CVE-")]

    # ----------------------------------------------------------------- OpenVAS
    def _openvas(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        """Full network vuln scan via GVM/GMP. Degrades cleanly if unavailable."""
        try:
            from gvm.connections import TLSConnection, UnixSocketConnection
            from gvm.protocols.gmp import Gmp
            from gvm.transforms import EtreeCheckCommandTransform
        except ImportError:
            self.audit.warn("python-gvm not installed; skipping OpenVAS. "
                            "Install with: pip install python-gvm  (and configure GVM).")
            return [self._openvas_unavailable(target, "python-gvm not installed")]

        host = self.cfg.get("tools.openvas.gmp_host", "127.0.0.1")
        port = int(self.cfg.get("tools.openvas.gmp_port", 9390))
        user = self.cfg.get("tools.openvas.username", "admin")
        password = self.cfg.secret(self.cfg.get("tools.openvas.password_env", "DH_GVM_PASS")) or ""
        sock = options.get("gvm_socket")   # e.g. /run/gvmd/gvmd.sock

        try:
            connection = (UnixSocketConnection(path=sock) if sock
                          else TLSConnection(hostname=host, port=port))
            transform = EtreeCheckCommandTransform()
            scan_target = normalize_target(target)
            with Gmp(connection=connection, transform=transform) as gmp:
                gmp.authenticate(user, password)
                findings = self._run_gvm_task(gmp, scan_target, options)
            return findings
        except Exception as e:
            self.audit.warn(f"OpenVAS unavailable ({e}); continuing without it.")
            return [self._openvas_unavailable(target, str(e))]

    def _run_gvm_task(self, gmp, scan_target: str, options: Dict[str, Any]) -> List[Finding]:
        # Full & fast config is a well-known GVM UUID; override via options if needed.
        config_id = options.get("gvm_config_id", "daba56c8-73ec-11df-a475-002264764cea")
        scanner_id = options.get("gvm_scanner_id", "08b69003-5fc2-4037-a479-93b440211c73")

        tgt = gmp.create_target(name=f"DH-{scan_target}-{int(time.time())}",
                                hosts=[scan_target]).xpath("@id")[0]
        task = gmp.create_task(name=f"DH-scan-{scan_target}-{int(time.time())}",
                               config_id=config_id, target_id=tgt,
                               scanner_id=scanner_id).xpath("@id")[0]
        report_id = gmp.start_task(task).xpath("//report_id/text()")
        report_id = report_id[0] if report_id else None
        self.audit.info(f"OpenVAS task started (id={task}); polling for completion…")

        timeout = int(options.get("openvas_timeout", 3600))
        deadline = time.time() + timeout
        while time.time() < deadline:
            status = gmp.get_task(task).xpath("//status/text()")
            status = status[0] if status else "Unknown"
            if status == "Done":
                break
            time.sleep(15)

        findings: List[Finding] = []
        if report_id:
            report = gmp.get_report(report_id, details=True)
            for res in report.xpath("//results/result"):
                name = (res.findtext("name") or "Vulnerability").strip()
                sev = float(res.findtext("severity") or 0)
                host = (res.findtext("host") or scan_target).strip()
                desc = (res.findtext("description") or "").strip()
                findings.append(Finding(
                    title=f"OpenVAS: {name}",
                    target=host, severity=self._cvss_to_sev(sev), source="openvas",
                    description=desc[:1500], evidence=f"CVSS {sev} on {host}",
                    cvss=sev, remediation="Apply vendor patches/configuration per the NVT details.",
                    metadata={"nvt": res.findtext("nvt/@oid") or ""},
                ))
        return findings or [self._openvas_unavailable(scan_target, "scan completed with no results")]

    @staticmethod
    def _cvss_to_sev(score: float) -> str:
        if score >= 9.0: return "critical"
        if score >= 7.0: return "high"
        if score >= 4.0: return "medium"
        if score > 0.0:  return "low"
        return "info"

    def _openvas_unavailable(self, target: str, reason: str) -> Finding:
        return Finding(
            title="OpenVAS scan not performed",
            target=normalize_target(target), severity="info", source="openvas",
            description=f"The OpenVAS/GVM engine was not used for this run: {reason}. "
                        "See docs/INSTALL_HEAVY_STACKS.md to provision and start GVM, then "
                        "re-run with --openvas.",
            evidence=reason,
            remediation="Provision GVM (gvm-setup), sync feeds, start services, set DH_GVM_PASS.",
        )
