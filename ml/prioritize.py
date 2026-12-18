"""
ml.prioritize
=============
Risk prioritisation plugin.

Two modes (``ml.mode`` in config):

* ``heuristic`` (default, zero extra deps): a transparent, explainable scoring
  function that combines severity, CVSS, exploit availability, confirmation
  status and exposure into a 0–100 risk score.
* ``model`` (optional): if ``scikit-learn`` + a trained model are present, use
  it to predict a risk score from the same feature vector; otherwise fall back
  to the heuristic automatically.

The prioritiser never changes a finding's factual severity — it adds a
``risk_score`` used to *order* remediation. Explainability matters in security,
so the heuristic is intentionally simple and auditable.
"""
from __future__ import annotations

from typing import List

_SEVERITY_BASE = {"critical": 90, "high": 70, "medium": 45, "low": 20, "info": 5, "unknown": 10}
# Sources that imply a concrete, weaponised path carry more weight.
_SOURCE_BONUS = {"metasploit": 15, "searchsploit": 12, "openvas": 8, "owasp-zap": 5,
                 "nikto": 4, "nmap": 2, "whatweb": 0, "wfuzz": 3}


def _features(finding) -> dict:
    md = finding.metadata or {}
    return {
        "sev_base": _SEVERITY_BASE.get(finding.severity.lower(), 10),
        "cvss": float(finding.cvss) if finding.cvss else 0.0,
        "has_exploit": 1 if finding.source in ("metasploit", "searchsploit") else 0,
        "confirmed": 1 if "confirmed" in (finding.title or "").lower() else 0,
        "cve_count": len(finding.cve or []),
        "source_bonus": _SOURCE_BONUS.get(finding.source, 0),
        "match_count": int(md.get("match_count", md.get("hit_count", 0)) or 0),
    }


def heuristic_score(finding) -> float:
    f = _features(finding)
    score = f["sev_base"]
    score += f["cvss"] * 1.0                      # 0–10 -> up to +10
    score += f["source_bonus"]
    score += 10 if f["has_exploit"] else 0
    score += 15 if f["confirmed"] else 0
    score += min(f["cve_count"] * 3, 9)
    score += min(f["match_count"], 5)
    return float(max(0.0, min(100.0, round(score, 1))))


class Prioritizer:
    def __init__(self, config, audit=None):
        self.mode = config.get("ml.mode", "heuristic")
        self.model_path = config.path("ml.model_path")
        self.audit = audit
        self._model = None
        if self.mode == "model":
            self._try_load_model()

    def _try_load_model(self):
        try:
            import joblib  # noqa
            if self.model_path.exists():
                import joblib
                self._model = joblib.load(self.model_path)
            else:
                if self.audit:
                    self.audit.warn("ML model file not found; using heuristic prioritiser.")
        except Exception as e:
            if self.audit:
                self.audit.warn(f"ML model unavailable ({e}); using heuristic prioritiser.")
            self._model = None

    def score(self, finding) -> float:
        if self._model is not None:
            try:
                f = _features(finding)
                vec = [[f["sev_base"], f["cvss"], f["has_exploit"], f["confirmed"],
                        f["cve_count"], f["source_bonus"], f["match_count"]]]
                return float(max(0.0, min(100.0, self._model.predict(vec)[0])))
            except Exception:
                pass
        return heuristic_score(finding)

    def prioritize(self, findings: List) -> List:
        for f in findings:
            f.risk_score = self.score(f)
        findings.sort(key=lambda x: (x.risk_score or 0, x.severity_rank()), reverse=True)
        if self.audit:
            self.audit.event("ml.prioritize", result="success",
                             detail={"mode": self.mode if self._model else "heuristic",
                                     "scored": len(findings)})
        return findings
