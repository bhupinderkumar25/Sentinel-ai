"""Detection rules. Each rule is a function ``(events_df) -> list[Finding]``.

Add a new rule by decorating a function with ``@rule("my_rule_id")``; it is
picked up automatically - nothing else needs to change.
"""
from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import unquote

import pandas as pd

log = logging.getLogger(__name__)
WINDOW = "5min"
PRIV_USERS = {"root", "admin", "administrator"}


@dataclass
class Finding:
    rule_id: str
    category: str
    title: str
    base_severity: float          # 0-100 before anomaly / volume adjustments
    first_seen: pd.Timestamp
    last_seen: pd.Timestamp
    count: int
    src_ip: str | None = None
    user: str | None = None
    host: str | None = None
    evidence: dict = field(default_factory=dict)


RULES: dict[str, Callable[[pd.DataFrame], list[Finding]]] = {}


def rule(rule_id: str):
    def deco(fn):
        RULES[rule_id] = fn
        return fn
    return deco


def run_rules(events: pd.DataFrame) -> list[Finding]:
    findings: list[Finding] = []
    for rid, fn in RULES.items():
        try:
            findings.extend(fn(events))
        except Exception:  # one broken rule must not stop the pipeline
            log.exception("rule %s failed", rid)
    return findings


# ----------------------------------------------------------------- helpers
def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _auth_failures(ev: pd.DataFrame) -> pd.DataFrame:
    d = ev[(ev["event_type"] == "login_failed") & ev["src_ip"].notna()].copy()
    d["w"] = d["timestamp"].dt.floor(WINDOW)
    return d


# ------------------------------------------------------------------- rules
@rule("brute_force")
def brute_force(ev):
    d = _auth_failures(ev)
    if d.empty:
        return []
    g = d.groupby(["src_ip", "w"]).agg(n=("user", "size"), nusers=("user", "nunique")).reset_index()
    out = []
    for ip in g[(g["n"] >= 10) & (g["nusers"] <= 3)]["src_ip"].unique():
        s = d[d["src_ip"] == ip]
        out.append(Finding(
            "brute_force", "Brute Force", "Repeated failed logins (brute force)", 65,
            s["timestamp"].min(), s["timestamp"].max(), len(s), src_ip=ip, host=s["host"].iloc[0],
            evidence={"top_users": s["user"].value_counts().head(3).to_dict(), "failures": len(s)},
        ))
    return out


@rule("password_spray")
def password_spray(ev):
    d = _auth_failures(ev)
    if d.empty:
        return []
    g = d.groupby(["src_ip", "w"]).agg(n=("user", "size"), nusers=("user", "nunique")).reset_index()
    out = []
    for ip in g[(g["n"] >= 6) & (g["nusers"] >= 6)]["src_ip"].unique():
        s = d[d["src_ip"] == ip]
        out.append(Finding(
            "password_spray", "Credential Attack", "Password spraying across many accounts", 72,
            s["timestamp"].min(), s["timestamp"].max(), len(s), src_ip=ip, host=s["host"].iloc[0],
            evidence={"distinct_users": int(s["user"].nunique()), "failures": len(s)},
        ))
    return out


@rule("account_compromise")
def account_compromise(ev):
    fails = ev[ev["event_type"] == "login_failed"]
    succ = ev[(ev["event_type"] == "login_success") & ev["src_ip"].notna()]
    out, seen = [], set()
    for _, s in succ.iterrows():
        prior = fails[(fails["src_ip"] == s["src_ip"]) & (fails["timestamp"] <= s["timestamp"])
                      & (fails["timestamp"] >= s["timestamp"] - pd.Timedelta("30min"))]
        key = (s["src_ip"], s["user"])
        if len(prior) >= 5 and key not in seen:
            seen.add(key)
            out.append(Finding(
                "account_compromise", "Account Compromise", "Successful login after repeated failures", 82,
                prior["timestamp"].min(), s["timestamp"], len(prior) + 1, src_ip=s["src_ip"],
                user=s["user"], host=s["host"], evidence={"prior_failures": len(prior)},
            ))
    return out


@rule("port_scan")
def port_scan(ev):
    d = ev[(ev["source"] == "network") & ev["src_ip"].notna() & ev["port"].notna()].copy()
    if d.empty:
        return []
    d["w"] = d["timestamp"].dt.floor(WINDOW)
    g = d.groupby(["src_ip", "w"])["port"].nunique().reset_index(name="ports")
    out = []
    for ip in g[g["ports"] >= 15]["src_ip"].unique():
        s = d[d["src_ip"] == ip]
        out.append(Finding(
            "port_scan", "Reconnaissance", "Port scan against internal hosts", 55,
            s["timestamp"].min(), s["timestamp"].max(), len(s), src_ip=ip,
            evidence={"distinct_ports": int(s["port"].nunique()),
                      "targets": [str(x) for x in s["dst_ip"].dropna().unique()[:3]],
                      "blocked": int((s["action"] == "DROP").sum())},
        ))
    return out


ATTACK_RE = re.compile(
    r"(union\s+select|'\s*or\s*'?1'?\s*=\s*'?1|\.\./|<script|/etc/passwd|;\s*(wget|curl)\b|\bcmd=|\bexec\()", re.I)


@rule("web_attack")
def web_attack(ev):
    d = ev[(ev["source"] == "web") & ev["path"].notna()].copy()
    if d.empty:
        return []
    d["decoded"] = d["path"].map(unquote)
    d = d[d["decoded"].map(lambda p: bool(ATTACK_RE.search(p)))]
    out = []
    for ip, s in d.groupby("src_ip"):
        out.append(Finding(
            "web_attack", "Web Attack", "Injection / traversal payloads in web requests", 70 + min(len(s), 10),
            s["timestamp"].min(), s["timestamp"].max(), len(s), src_ip=ip, host="web",
            evidence={"sample_paths": [p[:80] for p in s["decoded"].head(3)]},
        ))
    return out


SENSITIVE_RE = r"/(?:\.env|\.git|wp-login\.php|wp-admin|phpmyadmin|admin|backup|config\.php|\.htaccess)"


@rule("web_recon")
def web_recon(ev):
    d = ev[(ev["source"] == "web") & ev["src_ip"].notna()].copy()
    if d.empty:
        return []
    d["err"] = d["status"].astype(str).str.startswith("4")
    d["sens"] = d["path"].fillna("").str.contains(SENSITIVE_RE, case=False, regex=True)
    out = []
    for ip, s in d.groupby("src_ip"):
        errs, sens = int(s["err"].sum()), int(s.loc[s["sens"], "path"].nunique())
        if errs >= 20 or sens >= 4:
            out.append(Finding(
                "web_recon", "Reconnaissance", "Web scanning for hidden or sensitive paths", 50,
                s["timestamp"].min(), s["timestamp"].max(), len(s), src_ip=ip, host="web",
                evidence={"errors_4xx": errs, "sensitive_paths": sens,
                          "examples": [str(p) for p in s.loc[s["sens"], "path"].unique()[:3]]},
            ))
    return out


@rule("off_hours_privileged")
def off_hours_privileged(ev):
    priv = ev[(ev["event_type"] == "sudo") | ((ev["event_type"] == "login_success") & ev["user"].isin(PRIV_USERS))]
    priv = priv[priv["timestamp"].dt.hour < 5]
    out = []
    for user, s in priv.groupby("user"):
        out.append(Finding(
            "off_hours_privileged", "Policy Violation", "Privileged activity outside business hours", 45,
            s["timestamp"].min(), s["timestamp"].max(), len(s), user=user, host=s["host"].iloc[0],
            evidence={"events": len(s), "source_ips": [str(x) for x in s["src_ip"].dropna().unique()[:3]]},
        ))
    return out


@rule("data_exfiltration")
def data_exfiltration(ev):
    d = ev[(ev["source"] == "network") & (ev["action"] == "ALLOW") & ev["dst_ip"].notna() & ev["bytes"].notna()].copy()
    d = d[~d["dst_ip"].map(_is_private)]
    if d.empty:
        return []
    d["w"] = d["timestamp"].dt.floor("1h")
    g = d.groupby(["src_ip", "w"])["bytes"].sum().reset_index()
    out = []
    for ip in g[g["bytes"] >= 200e6]["src_ip"].unique():
        s = d[d["src_ip"] == ip]
        out.append(Finding(
            "data_exfiltration", "Data Exfiltration", "Unusually large outbound transfer", 80,
            s["timestamp"].min(), s["timestamp"].max(), len(s), src_ip=ip,
            evidence={"total_mb": round(float(s["bytes"].sum()) / 1e6), "top_destination": str(s["dst_ip"].mode().iloc[0])},
        ))
    return out
