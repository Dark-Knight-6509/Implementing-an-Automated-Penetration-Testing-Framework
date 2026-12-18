"""
modules.web_fuzz
================
Phase 2c — Active web content discovery & fuzzing with **Wfuzz**
(and, optionally, an OWASP ZAP *active* scan).

Content discovery issues many requests, so it sits behind the ``scan.fuzz``
permission and uses a bounded wordlist by default. It is still non-destructive
(GET requests enumerating resources); genuinely intrusive ZAP active scanning
is additionally gated behind aggressive mode.
"""
from __future__ import annotations

import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse

from .base import BaseModule, Finding, ModuleError

# Common Kali wordlist locations, in preference order.
_DEFAULT_WORDLISTS = [
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
]
# wfuzz result line: "000000002:   200   7 L   12 W   143 Ch   \"index\""
_WFUZZ_RE = re.compile(r'^\d+:\s+(\d{3})\s+.*?"([^"]*)"')


def _as_url(target: str) -> str:
    return target if "://" in target else "http://" + target


class WebFuzzModule(BaseModule):
    name = "web_fuzz"
    permission = "scan.fuzz"
    phase = "web"

    def run(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        url = _as_url(target)
        host = urlparse(url).hostname or target
        findings: List[Finding] = []

        if self.tool_available(self.tool_bin("wfuzz", "wfuzz")):
            findings += self._wfuzz(url, host, options)
        else:
            self.audit.warn("wfuzz not available; skipping content discovery.")

        if options.get("zap_active") and self.ctx.aggressive:
            findings += self._zap_active(url, host, options)

        self.audit.event("scan.fuzz.done", actor=self.ctx.actor, target=url,
                         result="success", detail={"findings": len(findings)})
        return findings

    # -------------------------------------------------------------------- wfuzz
    def _wfuzz(self, url: str, host: str, options: Dict[str, Any]) -> List[Finding]:
        binary = self.tool_bin("wfuzz", "wfuzz")
        wordlist = options.get("wordlist") or self._pick_wordlist()
        if not wordlist:
            return [Finding(
                title="Content discovery skipped: no wordlist found",
                target=host, severity="info", source="wfuzz",
                description="No wordlist was supplied and none of the default Kali wordlists were "
                            "present. Provide one with --wordlist.",
                evidence="searched: " + ", ".join(_DEFAULT_WORDLISTS))]

        # Bound the wordlist to keep the scan polite and quick.
        limit = int(options.get("fuzz_limit", 1500))
        wl_path = self._bounded_wordlist(wordlist, limit)
        hide = options.get("hide_codes", "404")
        fuzz_url = url.rstrip("/") + "/FUZZ"

        cmd = [binary, "-c", "-z", f"file,{wl_path}", "--hc", str(hide),
               "-t", str(options.get("threads", 10)), "-u", fuzz_url]
        res = self.run_tool(cmd, timeout=int(options.get("timeout", 900)),
                            raw_name=f"wfuzz_{host}")
        if wl_path != wordlist:
            try: Path(wl_path).unlink()
            except OSError: pass

        hits = []
        for line in res.stdout.splitlines():
            m = _WFUZZ_RE.match(line.strip())
            if m:
                code, payload = m.group(1), m.group(2)
                hits.append((code, payload))
        if not hits:
            return [Finding(
                title=f"Content discovery completed: no extra resources on {host}",
                target=host, severity="info", source="wfuzz",
                description="Wfuzz did not discover resources outside the hidden response codes.",
                evidence=(res.stdout[-800:] if res.stdout else res.stderr[-400:]),
                raw_ref=str(res.raw_path or ""))]

        interesting = [f"{code}  /{payload}" for code, payload in hits[:60]]
        sev = "medium" if any(p for c, p in hits
                              if any(k in p.lower() for k in
                                     ("admin", "backup", "config", ".git", "upload", "test",
                                      "old", "bak", "sql", "env"))) else "low"
        return [Finding(
            title=f"Discovered {len(hits)} web resource(s) on {host}",
            target=host, severity=sev, source="wfuzz",
            description="Wfuzz enumerated accessible paths. Sensitive or administrative paths "
                        "exposed here can broaden the attack surface.",
            evidence="\n".join(interesting),
            remediation="Remove or protect unintended resources (admin panels, backups, VCS "
                        "directories, config files); enforce authentication and proper access control.",
            raw_ref=str(res.raw_path or ""),
            metadata={"hit_count": len(hits)},
        )]

    def _pick_wordlist(self) -> str:
        for w in _DEFAULT_WORDLISTS:
            if Path(w).exists():
                return w
        return ""

    @staticmethod
    def _bounded_wordlist(path: str, limit: int) -> str:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                lines = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        except OSError:
            return path
        if len(lines) <= limit:
            return path
        tmp = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
        tmp.write("\n".join(lines[:limit]) + "\n"); tmp.close()
        return tmp.name

    # ------------------------------------------------------------- ZAP active
    def _zap_active(self, url: str, host: str, options: Dict[str, Any]) -> List[Finding]:
        try:
            import requests
        except ImportError:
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
            api("core/view/version")
        except Exception as e:
            self.audit.warn(f"ZAP daemon not reachable for active scan ({e}); skipping.")
            return []
        try:
            scan_id = api("ascan/action/scan", url=url,
                          recurse="true", inScopeOnly="false").get("scan")
            deadline = time.time() + int(options.get("zap_active_timeout", 600))
            while time.time() < deadline:
                st = api("ascan/view/status", scanId=scan_id).get("status", "0")
                if int(st) >= 100:
                    break
                time.sleep(5)
            alerts = api("core/view/alerts", baseurl=url).get("alerts", [])
        except Exception as e:
            self.audit.warn(f"ZAP active scan error: {e}")
            return []

        sev_map = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "info"}
        out = []
        for a in alerts:
            out.append(Finding(
                title=f"ZAP active: {a.get('alert', 'alert')}",
                target=host, severity=sev_map.get(a.get("risk", "Informational"), "info"),
                source="owasp-zap", description=a.get("description", "")[:1000],
                evidence=f"{a.get('url', url)}  param={a.get('param', '')}",
                remediation=a.get("solution", "")[:1000],
                metadata={"cweid": a.get("cweid"), "pluginId": a.get("pluginId")}))
        return out
