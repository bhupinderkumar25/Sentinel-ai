import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sentinel.parsers import parse_lines
from sentinel.pipeline import analyze
from sentinel.rules import RULES, rule, Finding
from sentinel.sample_data import generate_sample_logs


def _alerts():
    return analyze(parse_lines(generate_sample_logs(), 2026)).alerts


def test_parses_all_formats():
    ev = parse_lines(generate_sample_logs(), 2026)
    assert ev.attrs["skipped"] == 0
    assert set(ev["source"]) == {"auth", "web", "network"}


def test_detects_every_injected_attack():
    cats = set(_alerts()["category"])
    assert {"Brute Force", "Credential Attack", "Account Compromise", "Reconnaissance",
            "Web Attack", "Data Exfiltration", "Policy Violation"} <= cats


def test_ranking_and_quiet_baseline():
    a = _alerts()
    assert a.iloc[0]["category"] == "Account Compromise" and a.iloc[0]["severity"] == "Critical"
    assert a["severity_score"].is_monotonic_decreasing
    assert len(a) < 20                      # normal traffic must not flood the queue


def test_every_alert_has_explanation_and_steps():
    a = _alerts()
    assert a["explanation"].str.len().gt(20).all() and a["next_steps"].map(len).ge(2).all()


def test_new_rule_is_picked_up():
    @rule("demo_rule")
    def demo(ev):
        t = ev["timestamp"].min()
        return [Finding("demo_rule", "Demo", "Demo finding", 10, t, t, 1, src_ip="1.2.3.4")]
    try:
        assert "Demo" in set(_alerts()["category"])
    finally:
        RULES.pop("demo_rule")


def test_flask_dashboard():
    import app as web
    c = web.app.test_client()
    r = c.get("/")
    assert r.status_code == 200 and b"Account Compromise" in r.data
    assert b"SA-002" in c.get("/?alert=SA-002").data
    assert b"<script>alert(1)</script>" not in c.get("/?alert=SA-002").data      # log lines are HTML-escaped
    assert c.get("/alerts.csv").data.startswith(b"id,")
    bad = c.post("/analyze", data={"contamination": "0.03"}, follow_redirects=True)
    assert bad.status_code == 200


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn(); print("ok", name)
