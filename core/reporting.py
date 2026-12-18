"""
core.reporting
==============
Turns a prioritized list of findings into professional deliverables:

* ``.json`` — machine-readable, always written (feeds integrations / CI).
* ``.md``   — Markdown report for repos / PRs / quick review.
* ``.html`` — a self-contained, styled report (no external assets) suitable for
  reading in a browser or printing to PDF.

Each finding links to its raw evidence file on disk.
"""
from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

_SEV_COLOR = {"critical": "#7b1fa2", "high": "#c62828", "medium": "#ef6c00",
              "low": "#f9a825", "info": "#2e7d32"}
_SEV_ORDER = ["critical", "high", "medium", "low", "info"]


class ReportBuilder:
    def __init__(self, config, audit=None):
        self.cfg = config
        self.audit = audit
        self.out_dir = config.path("reporting.output_dir")
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.company = config.get("reporting.company", "Authorized Security Assessment")

    def build(self, findings: List, meta: Dict[str, Any],
              formats: List[str] | None = None) -> Dict[str, Path]:
        formats = formats or self.cfg.get("reporting.formats", ["html", "md", "json"])
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        base = self.out_dir / f"report_{meta.get('target_slug', 'target')}_{stamp}"
        written: Dict[str, Path] = {}

        data = self._to_payload(findings, meta)
        # JSON is always written (used by integrations / CI).
        jp = base.with_suffix(".json")
        jp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        written["json"] = jp

        if "md" in formats:
            mp = base.with_suffix(".md")
            mp.write_text(self._markdown(data), encoding="utf-8")
            written["md"] = mp
        if "html" in formats:
            hp = base.with_suffix(".html")
            hp.write_text(self._html(data), encoding="utf-8")
            written["html"] = hp

        if self.audit:
            self.audit.event("report.generate", actor=meta.get("actor", "system"),
                             target=meta.get("target", "-"), result="success",
                             detail={"formats": list(written), "findings": len(findings)})
        return written

    # ----------------------------------------------------------------- payload
    def _to_payload(self, findings: List, meta: Dict[str, Any]) -> Dict[str, Any]:
        counts = Counter(f.severity.lower() for f in findings)
        return {
            "tool": self.cfg.get("framework.name", "Dark_Hunter-APT"),
            "version": self.cfg.get("framework.version", "1.0.0"),
            "company": self.company,
            "generated": datetime.now(timezone.utc).isoformat(),
            "engagement": meta.get("engagement", ""),
            "operator": meta.get("actor", ""),
            "authorization_ref": meta.get("authorization_ref", ""),
            "target": meta.get("target", ""),
            "scope": meta.get("scope", []),
            "run_id": meta.get("run_id", ""),
            "phases": meta.get("phases", []),
            "summary": {s: counts.get(s, 0) for s in _SEV_ORDER},
            "total": len(findings),
            "findings": [f.to_dict() for f in findings],
        }

    # ---------------------------------------------------------------- markdown
    def _markdown(self, d: Dict[str, Any]) -> str:
        L: List[str] = []
        L.append(f"# {d['tool']} — Penetration Test Report")
        L.append("")
        L.append(f"**Engagement:** {d['engagement'] or 'N/A'}  ")
        L.append(f"**Target:** `{d['target']}`  ")
        L.append(f"**Operator:** {d['operator']}  ")
        L.append(f"**Authorization ref:** {d['authorization_ref'] or 'N/A'}  ")
        L.append(f"**Generated (UTC):** {d['generated']}  ")
        L.append(f"**Run ID:** {d['run_id']}")
        L.append("")
        L.append("> ⚠️ This assessment was performed under the operator's authorization and in "
                 "non-destructive mode unless explicitly noted. Do not test systems you are "
                 "not authorized to test.")
        L.append("")
        L.append("## Executive Summary")
        L.append("")
        L.append("| Severity | Count |")
        L.append("|----------|-------|")
        for s in _SEV_ORDER:
            L.append(f"| {s.capitalize()} | {d['summary'].get(s, 0)} |")
        L.append(f"| **Total** | **{d['total']}** |")
        L.append("")
        L.append("## Target & Authorization")
        L.append("")
        L.append(f"- **Target:** {', '.join(d['scope']) or d['target']}")
        L.append(f"- **Authorization reference:** {d['authorization_ref'] or 'N/A'}")
        L.append("")
        L.append("## Methodology / Phases Executed")
        L.append("")
        for p in d["phases"]:
            L.append(f"- {p}")
        L.append("")
        L.append("## Findings")
        L.append("")
        for i, f in enumerate(d["findings"], 1):
            L.append(f"### {i}. [{f['severity'].upper()}] {f['title']}")
            L.append("")
            L.append(f"- **Target:** `{f['target']}`")
            L.append(f"- **Source tool:** {f['source']}")
            if f.get("risk_score") is not None:
                L.append(f"- **Risk score:** {f['risk_score']}/100")
            if f.get("cvss"):
                L.append(f"- **CVSS:** {f['cvss']}")
            if f.get("cve"):
                L.append(f"- **CVE:** {', '.join(f['cve'])}")
            L.append("")
            L.append(f"**Description:** {f['description']}")
            L.append("")
            if f.get("evidence"):
                L.append("**Evidence:**")
                L.append("```")
                L.append(f["evidence"][:4000])
                L.append("```")
            L.append("")
            if f.get("remediation"):
                L.append(f"**Remediation:** {f['remediation']}")
            if f.get("raw_ref"):
                L.append(f"\n_Raw evidence: `{f['raw_ref']}`_")
            L.append("")
            L.append("---")
            L.append("")
        return "\n".join(L)

    # -------------------------------------------------------------------- html
    def _html(self, d: Dict[str, Any]) -> str:
        e = html.escape

        def sev_badge(s):
            c = _SEV_COLOR.get(s.lower(), "#555")
            return f'<span class="badge" style="background:{c}">{e(s.upper())}</span>'

        summary_cards = "".join(
            f'<div class="card" style="border-top:4px solid {_SEV_COLOR[s]}">'
            f'<div class="num">{d["summary"].get(s,0)}</div>'
            f'<div class="lbl">{s.capitalize()}</div></div>'
            for s in _SEV_ORDER)

        rows = []
        for i, f in enumerate(d["findings"], 1):
            refs = "".join(f'<a href="{e(r)}">{e(r)}</a> ' for r in f.get("references", []))
            cves = ", ".join(e(c) for c in f.get("cve", []))
            rows.append(f"""
            <div class="finding">
              <h3>{i}. {sev_badge(f['severity'])} {e(f['title'])}</h3>
              <table class="meta">
                <tr><th>Target</th><td><code>{e(f['target'])}</code></td>
                    <th>Source</th><td>{e(f['source'])}</td></tr>
                <tr><th>Risk score</th><td>{e(str(f.get('risk_score','-')))}/100</td>
                    <th>CVSS</th><td>{e(str(f.get('cvss','-')))}</td></tr>
                {'<tr><th>CVE</th><td colspan=3>'+cves+'</td></tr>' if cves else ''}
              </table>
              <p><strong>Description.</strong> {e(f['description'])}</p>
              {'<pre class="evidence">'+e(f['evidence'][:4000])+'</pre>' if f.get('evidence') else ''}
              {'<p><strong>Remediation.</strong> '+e(f['remediation'])+'</p>' if f.get('remediation') else ''}
              {'<p class="refs">'+refs+'</p>' if refs else ''}
              {'<p class="raw">Raw evidence: <code>'+e(f['raw_ref'])+'</code></p>' if f.get('raw_ref') else ''}
            </div>""")

        phases = "".join(f"<li>{e(p)}</li>" for p in d["phases"])
        scope = e(", ".join(d["scope"]) or d["target"])

        return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(d['tool'])} Report — {e(d['target'])}</title>
<style>
 :root {{ --fg:#1a1a2e; --muted:#555; --line:#e0e0e0; --bg:#fff; }}
 * {{ box-sizing:border-box; }}
 body {{ font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
        color:var(--fg); margin:0; background:#f4f5f7; }}
 .wrap {{ max-width:960px; margin:0 auto; background:var(--bg); padding:40px;
         box-shadow:0 0 20px rgba(0,0,0,.06); }}
 header {{ border-bottom:3px solid #1a1a2e; padding-bottom:16px; margin-bottom:24px; }}
 h1 {{ margin:0; font-size:26px; letter-spacing:.5px; }}
 h1 small {{ color:var(--muted); font-weight:normal; font-size:14px; }}
 .kv {{ color:var(--muted); font-size:14px; line-height:1.7; margin-top:8px; }}
 .warn {{ background:#fff3cd; border:1px solid #ffe08a; padding:10px 14px; border-radius:6px;
          font-size:13px; margin:18px 0; }}
 .cards {{ display:flex; gap:12px; flex-wrap:wrap; margin:18px 0; }}
 .card {{ flex:1; min-width:120px; background:#fafafa; border:1px solid var(--line);
          border-radius:8px; padding:16px; text-align:center; }}
 .card .num {{ font-size:30px; font-weight:700; }}
 .card .lbl {{ color:var(--muted); font-size:13px; text-transform:uppercase; }}
 h2 {{ margin-top:34px; border-bottom:1px solid var(--line); padding-bottom:6px; }}
 .badge {{ color:#fff; padding:2px 8px; border-radius:4px; font-size:12px; vertical-align:middle; }}
 .finding {{ border:1px solid var(--line); border-radius:8px; padding:18px; margin:16px 0; }}
 .finding h3 {{ margin:0 0 10px; font-size:17px; }}
 table.meta {{ width:100%; border-collapse:collapse; font-size:13px; margin-bottom:10px; }}
 table.meta th {{ text-align:left; color:var(--muted); width:90px; padding:3px 6px; }}
 table.meta td {{ padding:3px 6px; }}
 pre.evidence {{ background:#1a1a2e; color:#d6e7ff; padding:12px; border-radius:6px;
                 overflow:auto; font-size:12px; max-height:320px; }}
 .refs a {{ font-size:12px; color:#2b4a8b; display:inline-block; margin-right:8px; }}
 .raw code {{ font-size:11px; color:var(--muted); }}
 footer {{ margin-top:30px; color:var(--muted); font-size:12px; text-align:center; }}
 code {{ background:#f0f0f3; padding:1px 4px; border-radius:3px; }}
</style></head><body><div class="wrap">
 <header>
   <h1>{e(d['tool'])} <small>v{e(d['version'])} · Penetration Test Report</small></h1>
   <div class="kv">
     <b>Engagement:</b> {e(d['engagement'] or 'N/A')} &nbsp;|&nbsp;
     <b>Target:</b> <code>{e(d['target'])}</code><br>
     <b>Operator:</b> {e(d['operator'])} &nbsp;|&nbsp;
     <b>Authorization:</b> {e(d['authorization_ref'] or 'N/A')}<br>
     <b>Run ID:</b> {e(d['run_id'])} &nbsp;|&nbsp;
     <b>Generated (UTC):</b> {e(d['generated'])}
   </div>
 </header>
 <div class="warn">⚠️ Performed under the operator's authorization, non-destructive mode unless
   explicitly noted. Target: <code>{scope}</code>.</div>

 <h2>Executive Summary</h2>
 <div class="cards">{summary_cards}
   <div class="card" style="border-top:4px solid #1a1a2e">
     <div class="num">{d['total']}</div><div class="lbl">Total</div></div>
 </div>

 <h2>Target &amp; Authorization</h2>
 <ul>
   <li><b>Target:</b> <code>{scope}</code></li>
   <li><b>Authorization reference:</b> {e(d['authorization_ref'] or 'N/A')}</li>
 </ul>

 <h2>Methodology / Phases Executed</h2>
 <ol>{phases}</ol>

 <h2>Findings ({d['total']})</h2>
 {''.join(rows) if rows else '<p>No findings recorded.</p>'}

 <footer>Generated by {e(d['tool'])} v{e(d['version'])} — {e(d['company'])}.<br>
   This document contains sensitive security information. Handle per your data-classification policy.</footer>
</div></body></html>"""
