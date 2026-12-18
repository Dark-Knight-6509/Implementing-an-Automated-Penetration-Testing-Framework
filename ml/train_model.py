#!/usr/bin/env python3
"""
ml.train_model
==============
Optional: train a scikit-learn model for the 'model' prioritisation mode.

The default heuristic prioritiser needs *no* dependencies and is fully
explainable, which is usually what you want for security triage. This script is
provided so teams who prefer a learned ranking can bootstrap one from their own
historical, labelled findings.

Feature vector (must match ml/prioritize.py):
    [sev_base, cvss, has_exploit, confirmed, cve_count, source_bonus, match_count]

Usage:
    pip install scikit-learn joblib
    python ml/train_model.py training_data.csv   # CSV: features...,risk_label
The trained model is saved to ml/risk_model.joblib; then set `ml.mode: model`
in config/config.yaml.
"""
from __future__ import annotations

import sys
from pathlib import Path


def main(csv_path: str):
    try:
        import numpy as np
        from sklearn.ensemble import GradientBoostingRegressor
        import joblib
    except ImportError:
        sys.exit("Install deps first:  pip install scikit-learn joblib numpy")

    rows = []
    for line in Path(csv_path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.lower().startswith("sev_base"):
            continue
        rows.append([float(x) for x in line.split(",")])
    if not rows:
        sys.exit("No training rows found.")

    data = np.array(rows)
    X, y = data[:, :-1], data[:, -1]
    model = GradientBoostingRegressor(random_state=42)
    model.fit(X, y)
    out = Path(__file__).resolve().parent / "risk_model.joblib"
    joblib.dump(model, out)
    print(f"✓ trained on {len(rows)} samples -> {out}")
    print("Now set  ml.mode: model  in config/config.yaml")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python ml/train_model.py <training_data.csv>")
    main(sys.argv[1])
