"""
modules.network_scan
=====================
Phase 1 — Host discovery & service enumeration using **Nmap**.

Runs an unprivileged TCP connect scan by default (works without root), parses
Nmap's XML output with the standard library, and emits one normalized
:class:`Finding` summarising each live host plus per-service findings. Notable
services (telnet, ftp, smb, rdp, etc.) are flagged at an elevated severity so
the prioritiser and report highlight them.

Safety: the ``--script`` value (if any) is vetted by the ScopeGuard; disruptive
categories (dos/broadcast/brute/exploit) are refused unless aggressive mode is on.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any, Dict, List

from core.scope_guard import normalize_target
from .base import BaseModule, Finding, ModuleError

# Services worth calling out when found exposed.
_NOTABLE = {
    "telnet": ("high", "Telnet transmits credentials in clear text."),
    "ftp": ("medium", "FTP is often unauthenticated/clear-text; check for anonymous access."),
    "rlogin": ("high", "r-services are insecure legacy remote access."),
    "rsh": ("high", "r-services are insecure legacy remote access."),
    "vnc": ("medium", "VNC exposed to the network; verify authentication and encryption."),
    "ms-wbt-server": ("medium", "RDP exposed; ensure NLA and patching (BlueKeep-class risk)."),
    "microsoft-ds": ("medium", "SMB exposed; verify signing and patch level (EternalBlue-class)."),
    "netbios-ssn": ("medium", "NetBIOS/SMB exposed on the network."),
    "mysql": ("low", "Database port reachable; confirm it is not internet-exposed."),
    "ms-sql-s": ("low", "Database port reachable; confirm it is not internet-exposed."),
    "mongodb": ("medium", "MongoDB reachable; verify authentication is enforced."),
    "redis": ("medium", "Redis reachable; default installs allow unauthenticated access."),
    "smtp": ("low", "SMTP exposed; check for open relay / user enumeration."),
    "snmp": ("medium", "SNMP exposed; default community strings are a common weakness."),
}


class NetworkScanModule(BaseModule):
    name = "network_scan"
    permission = "scan.network"
    phase = "discovery"

    def run(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        binary = self.tool_bin("nmap", "nmap")
        self.require_tool(binary)

        timing = int(options.get("timing", self.cfg.get("safety.default_nmap_timing", 3)))
        ports = options.get("ports")                 # e.g. "1-1024" or "top" or None
        scripts = options.get("scripts", "")         # e.g. "default" (maps to -sC)
        discovery_only = bool(options.get("discovery_only", False))
        privileged = bool(options.get("privileged", False))

        # Vet any requested NSE scripts.
        decision = self.guard.check_nmap_scripts(scripts, self.ctx.aggressive)
        if not decision.allowed:
            raise ModuleError(decision.reason)

        cmd = [binary, "-oX", "-", f"-T{timing}", "-Pn"]
        if discovery_only:
            cmd.append("-sn")                        # ping/host discovery only
        else:
            cmd.append("-sS" if privileged else "-sT")   # SYN (root) vs connect scan
            cmd.append("-sV")                            # service/version detection
            if ports == "top" or ports is None:
                cmd += ["--top-ports", str(options.get("top_ports", 1000))]
            elif ports:
                cmd += ["-p", str(ports)]
            if scripts:
                cmd += ["--script", scripts]
        cmd.append(normalize_target(target))

        res = self.run_tool(cmd, timeout=int(options.get("timeout", 2400)),
                            raw_name=f"nmap_{normalize_target(target)}", raw_ext="xml")
        if not res.stdout.strip().startswith("<?xml"):
            # nmap wrote XML to stdout; if not, surface stderr for debugging.
            raise ModuleError(f"nmap did not return XML. stderr: {res.stderr[:400]}")

        return self._parse(res.stdout, target, str(res.raw_path or ""))

    # ------------------------------------------------------------------ parsing
    def _parse(self, xml_text: str, target: str, raw_ref: str) -> List[Finding]:
        findings: List[Finding] = []
        root = ET.fromstring(xml_text)
        live_hosts = 0

        for host in root.findall("host"):
            state = host.find("status")
            if state is not None and state.get("state") != "up":
                continue
            live_hosts += 1
            addr = self._host_addr(host)
            open_ports = []
            for port in host.findall("./ports/port"):
                st = port.find("state")
                if st is None or st.get("state") != "open":
                    continue
                portid = port.get("portid")
                proto = port.get("protocol")
                svc = port.find("service")
                sname = svc.get("name", "unknown") if svc is not None else "unknown"
                product = (svc.get("product", "") if svc is not None else "").strip()
                version = (svc.get("version", "") if svc is not None else "").strip()
                banner = " ".join(x for x in (product, version) if x)
                open_ports.append(f"{portid}/{proto} {sname}" + (f" ({banner})" if banner else ""))

                sev, note = _NOTABLE.get(sname, ("info", ""))
                findings.append(Finding(
                    title=f"Open service: {sname} on {addr}:{portid}/{proto}",
                    target=addr, severity=sev, source="nmap",
                    description=(f"Service '{sname}'"
                                 + (f" — {banner}" if banner else "")
                                 + (f". {note}" if note else "")),
                    evidence=f"{addr}:{portid}/{proto} open  {sname} {banner}".strip(),
                    remediation=("Confirm the service is required and in scope; restrict exposure "
                                 "with firewalling, enforce authentication/encryption, and patch "
                                 "to the latest version."),
                    raw_ref=raw_ref,
                    metadata={"port": portid, "protocol": proto, "service": sname,
                              "product": product, "version": version},
                ))

            # Host summary finding.
            findings.append(Finding(
                title=f"Host up: {addr} ({len(open_ports)} open ports)",
                target=addr, severity="info", source="nmap",
                description="Live host discovered during network scan.",
                evidence=("Open ports:\n  " + "\n  ".join(open_ports)) if open_ports
                         else "No open TCP ports detected in the scanned range.",
                remediation="Review exposed services against the asset's intended role.",
                raw_ref=raw_ref,
                metadata={"open_port_count": len(open_ports)},
            ))

        self.audit.event("scan.network.done", actor=self.ctx.actor, target=target,
                         result="success",
                         detail={"live_hosts": live_hosts, "findings": len(findings)})
        if live_hosts == 0:
            findings.append(Finding(
                title=f"No live hosts detected for {target}",
                target=normalize_target(target), severity="info", source="nmap",
                description="Nmap reported no hosts up. The target may be down, filtered, "
                            "or blocking probes.",
                evidence="host status != up", raw_ref=raw_ref,
            ))
        return findings

    @staticmethod
    def _host_addr(host) -> str:
        # Prefer IPv4, fall back to any address or hostname.
        for a in host.findall("address"):
            if a.get("addrtype") == "ipv4":
                return a.get("addr")
        for a in host.findall("address"):
            return a.get("addr")
        hn = host.find("./hostnames/hostname")
        return hn.get("name") if hn is not None else "unknown"
