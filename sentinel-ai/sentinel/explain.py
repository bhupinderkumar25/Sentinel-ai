"""Short plain-English explanations and recommended next steps per alert.

Deterministic and offline. To use an LLM instead, replace ``explain`` with a
function that sends the Finding to your model and returns (text, steps).
"""
from __future__ import annotations

from .rules import Finding


def _who(f: Finding) -> str:
    return f.src_ip or f.user or "an unknown source"


def _brute(f):
    e = f.evidence
    return (f"{_who(f)} made {e['failures']} failed logins on {f.host or 'a host'} in a short burst, "
            f"mostly against {', '.join(e['top_users']) or 'a few accounts'}. This pace points to automated password guessing.",
            [f"Block or rate-limit {f.src_ip} at the firewall.",
             "Confirm none of the targeted accounts logged in successfully afterwards.",
             "Disable direct root SSH login and require key-based auth or MFA.",
             "Consider fail2ban or similar automatic lockouts."])


def _spray(f):
    e = f.evidence
    return (f"{_who(f)} tried {e['distinct_users']} different accounts with few attempts each. "
            "Spreading attempts this way is designed to avoid per-account lockouts.",
            [f"Block {f.src_ip}.", "Check for any successful logins from this IP.",
             "Force resets on accounts that were targeted if any reuse weak passwords.",
             "Enable MFA and alert on one source hitting many accounts."])


def _compromise(f):
    return (f"User '{f.user}' logged in from {f.src_ip} right after {f.evidence['prior_failures']} failed attempts "
            "from the same address. The password was probably guessed, so the account may be compromised.",
            [f"Treat '{f.user}' as compromised: reset the password and revoke sessions and SSH keys.",
             "Review shell history, sudo logs and new processes since the login.",
             "Look for persistence: new users, authorized_keys changes, cron jobs.",
             f"Block {f.src_ip} and hunt for it in other logs."])


def _scan(f):
    e = f.evidence
    return (f"{_who(f)} probed {e['distinct_ports']} different ports on {', '.join(e['targets']) or 'internal hosts'} "
            f"({e['blocked']} connections blocked). This is typical reconnaissance before an attack.",
            [f"Block {f.src_ip} at the perimeter.", "Check whether any probed port is open that should not be.",
             "Review exposed services and close what is unused.", "Watch for follow-up exploitation from the same source."])


def _web_attack(f):
    return (f"{_who(f)} sent {f.count} requests containing injection or path-traversal payloads, such as "
            f"'{(f.evidence['sample_paths'] or [''])[0]}'. This looks like an attempt to exploit the web application.",
            [f"Block {f.src_ip} or challenge it with a WAF.", "Check app logs for 200 responses to these requests.",
             "Verify inputs are parameterized and sanitized.", "Patch the app and enable WAF rules for SQLi/XSS/traversal."])


def _recon(f):
    e = f.evidence
    return (f"{_who(f)} generated {e['errors_4xx']} client errors and probed {e['sensitive_paths']} sensitive paths "
            "(admin pages, .env, .git). This is typical automated scanning for exposed files.",
            ["Confirm none of the probed paths exist or are publicly reachable.",
             f"Rate-limit or block {f.src_ip}.", "Restrict admin interfaces by IP or VPN.", "Make sure secrets are never served from the web root."])


def _offhours(f):
    return (f"'{f.user}' had {f.evidence['events']} privileged action(s) between midnight and 5 AM. "
            "It may be legitimate, but it falls outside normal working hours.",
            [f"Ask the owner of '{f.user}' whether this was them.", "Review what commands were run.",
             "If unexpected, rotate credentials and check for related failed-login alerts."])


def _exfil(f):
    e = f.evidence
    return (f"{_who(f)} sent about {e['total_mb']} MB to external address {e['top_destination']} within an hour. "
            "That is far above normal and could indicate data theft.",
            [f"Isolate {f.src_ip} from the network if the transfer is unexplained.", f"Identify what data left and who owns {f.src_ip}.",
             f"Block or inspect traffic to {e['top_destination']}.", "Escalate to incident response and preserve logs."])


def _anomaly(f):
    r = f.evidence.get("reasons") or ["a combination of unusual traits"]
    return (f"{_who(f)} behaved differently from typical traffic: {'; '.join(r)} "
            f"(anomaly score {f.evidence.get('anomaly_score')}). No known rule matched, so treat as a lead.",
            [f"Review recent activity from {f.src_ip}.", "Check whether the source is a known scanner, partner or internal tool.",
             "If benign, whitelist it; if not, block it and write a rule for the pattern."])


EXPLAINERS = {
    "brute_force": _brute, "password_spray": _spray, "account_compromise": _compromise,
    "port_scan": _scan, "web_attack": _web_attack, "web_recon": _recon,
    "off_hours_privileged": _offhours, "data_exfiltration": _exfil, "anomaly": _anomaly,
}


def explain(f: Finding, anomaly_score: float = 0.0) -> tuple[str, list[str]]:
    fn = EXPLAINERS.get(f.rule_id)
    if fn is None:
        return (f"{f.title} involving {_who(f)} ({f.count} events).", ["Investigate the related events."])
    text, steps = fn(f)
    if f.rule_id != "anomaly" and anomaly_score >= 0.6:
        text += f" The ML model also flags this traffic as statistically unusual (score {anomaly_score:.2f})."
    return text, steps
