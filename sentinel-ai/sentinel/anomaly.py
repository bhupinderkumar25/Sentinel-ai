"""Unsupervised anomaly detection (Isolation Forest) over per-IP time windows."""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

WINDOW_MIN = 10
FEATURES = ["events", "bad_ratio", "distinct_users", "distinct_ports",
            "distinct_paths", "bytes_log"]
LABELS = {
    "events": "very high request volume", "bad_ratio": "high share of failed/blocked events",
    "distinct_users": "many different accounts tried", "distinct_ports": "many different ports touched",
    "distinct_paths": "many different URLs requested", "bytes_log": "unusually large data volume",
}


def build_features(ev: pd.DataFrame) -> pd.DataFrame:
    d = ev[ev["src_ip"].notna()].copy()
    d["window"] = d["timestamp"].dt.floor(f"{WINDOW_MIN}min")
    status = d["status"].fillna("").astype(str)
    d["bad"] = (status.eq("fail") | status.str.startswith(("4", "5")) | d["action"].eq("DROP")).astype(float)
    f = d.groupby(["src_ip", "window"]).agg(
        events=("timestamp", "size"), bad_ratio=("bad", "mean"),
        distinct_users=("user", "nunique"), distinct_ports=("port", "nunique"),
        distinct_paths=("path", "nunique"), bytes=("bytes", "sum"),
    ).reset_index()
    f["bytes_log"] = np.log1p(f["bytes"])
    return f


def detect(ev: pd.DataFrame, contamination: float = 0.03, random_state: int = 42) -> pd.DataFrame:
    """Return one row per (src_ip, window) with anomaly_score (0-1), is_anomaly, reasons."""
    f = build_features(ev)
    if len(f) < 20:
        f["anomaly_score"], f["is_anomaly"], f["reasons"] = 0.0, False, [[] for _ in range(len(f))]
        return f
    X = StandardScaler().fit_transform(f[FEATURES])
    model = IsolationForest(n_estimators=200, contamination=contamination, random_state=random_state).fit(X)
    raw = -model.score_samples(X)
    f["anomaly_score"] = (raw - raw.min()) / (raw.max() - raw.min() + 1e-9)
    f["is_anomaly"] = model.predict(X) == -1
    z = pd.DataFrame(X, columns=FEATURES)
    f["reasons"] = [
        [LABELS[c] for c, v in z.iloc[i].sort_values(ascending=False).head(2).items() if v > 2]
        for i in range(len(z))
    ]
    return f
