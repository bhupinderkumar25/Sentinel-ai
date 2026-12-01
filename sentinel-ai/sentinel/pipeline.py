"""End-to-end pipeline: events -> rules + ML -> ranked alerts."""
from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

from .anomaly import WINDOW_MIN, detect
from .rules import Finding, run_rules
from .scoring import build_alerts


@dataclass
class Result:
    events: pd.DataFrame
    alerts: pd.DataFrame
    windows: pd.DataFrame


def analyze(events: pd.DataFrame, contamination: float = 0.03, min_anomaly_score: float = 0.6) -> Result:
    findings = run_rules(events)
    windows = detect(events, contamination)
    step = pd.Timedelta(minutes=WINDOW_MIN)
    flagged = windows[windows["is_anomaly"] & (windows["anomaly_score"] >= min_anomaly_score)
                      & windows["reasons"].map(len).gt(0) & (windows["events"] >= 5)]   # must have a concrete outlier trait
    for _, w in flagged.iterrows():
        start, end = w["window"], w["window"] + step
        if any(f.src_ip == w["src_ip"] and f.first_seen < end and f.last_seen >= start for f in findings):
            continue                              # already explained by a rule
        sub = events[(events["src_ip"] == w["src_ip"]) & (events["timestamp"] >= start) & (events["timestamp"] < end)]
        findings.append(Finding(
            "anomaly", "Behavioral Anomaly", "Unusual activity pattern", 15 + 30 * float(w["anomaly_score"]),
            sub["timestamp"].min(), sub["timestamp"].max(), len(sub), src_ip=w["src_ip"],
            evidence={"anomaly_score": round(float(w["anomaly_score"]), 2), "reasons": list(w["reasons"])},
        ))
    return Result(events, build_alerts(findings, windows), windows)
