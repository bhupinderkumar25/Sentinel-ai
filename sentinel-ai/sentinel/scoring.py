"""Severity scoring and alert ranking."""
from __future__ import annotations

import json
import math

import pandas as pd

from .anomaly import WINDOW_MIN
from .explain import explain
from .rules import Finding

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]
ALERT_COLUMNS = ["id", "severity_score", "severity", "category", "title", "src_ip", "user", "host",
                 "first_seen", "last_seen", "count", "anomaly_score", "rule_id",
                 "explanation", "next_steps", "evidence"]


def severity_label(score: float) -> str:
    return "Critical" if score >= 85 else "High" if score >= 70 else "Medium" if score >= 45 else "Low"


def _overlap_score(groups: dict, f: Finding) -> float:
    w = groups.get(f.src_ip)
    if w is None:
        return 0.0
    m = (w["window"] <= f.last_seen) & (w["window"] + pd.Timedelta(minutes=WINDOW_MIN) > f.first_seen)
    return float(w.loc[m, "anomaly_score"].max()) if m.any() else 0.0


def build_alerts(findings: list[Finding], windows: pd.DataFrame) -> pd.DataFrame:
    groups = {ip: g for ip, g in windows.groupby("src_ip")} if not windows.empty else {}
    rows = []
    for f in findings:
        if f.rule_id == "anomaly":
            a, boost = float(f.evidence.get("anomaly_score", 0)), 0.0
        else:
            a = _overlap_score(groups, f)
            boost = 12 * a                       # ML agreement raises severity
        volume = min(6.0, 3 * math.log10(f.count + 1))
        score = min(100.0, f.base_severity + boost + volume)
        text, steps = explain(f, a)
        rows.append({
            "severity_score": round(score, 1), "severity": severity_label(score), "category": f.category,
            "title": f.title, "src_ip": f.src_ip, "user": f.user, "host": f.host,
            "first_seen": f.first_seen, "last_seen": f.last_seen, "count": f.count,
            "anomaly_score": round(a, 2), "rule_id": f.rule_id, "explanation": text, "next_steps": steps,
            "evidence": json.loads(json.dumps(f.evidence, default=str)),
        })
    df = pd.DataFrame(rows, columns=[c for c in ALERT_COLUMNS if c != "id"])
    df = df.sort_values(["severity_score", "last_seen"], ascending=[False, False]).reset_index(drop=True)
    df.insert(0, "id", [f"SA-{i + 1:03d}" for i in range(len(df))])
    return df
