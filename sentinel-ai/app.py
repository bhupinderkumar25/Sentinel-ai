"""Sentinel AI dashboard (Flask).  Run with:  python app.py   ->  http://127.0.0.1:5000"""
import json

import pandas as pd
from flask import Flask, Response, render_template, request

from sentinel.parsers import parse_lines
from sentinel.pipeline import analyze
from sentinel.sample_data import generate_sample_logs
from sentinel.scoring import SEVERITY_ORDER

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024   # 100 MB of uploads

# Single-user, in-memory state: fine for a local analyst tool.
STATE = {"result": None, "source": "Demo data", "contamination": 0.03, "skipped": 0}


def run_analysis(lines, source, contamination):
    events = parse_lines(lines)
    if events.empty:
        raise ValueError("No recognizable log lines found.")
    alerts = analyze(events, contamination=contamination).alerts
    alerts = alerts.astype(object).where(alerts.notna(), None)   # NaN -> None for templates
    STATE.update(result=(events, alerts), source=source, contamination=contamination,
                 skipped=events.attrs.get("skipped", 0))


def _bars(series, order=None):
    counts = series.value_counts()
    if order:
        counts = counts.reindex(order, fill_value=0)
    top = max(counts.max(), 1) if len(counts) else 1
    return [(str(k), int(v), round(100 * v / top)) for k, v in counts.items()]


@app.route("/")
def index():
    error = request.args.get("error")
    if STATE["result"] is None:
        run_analysis(generate_sample_logs(), "Demo data", STATE["contamination"])
    events, alerts = STATE["result"]

    sev_sel = request.args.getlist("sev") or SEVERITY_ORDER
    cats = sorted(alerts["category"].unique())
    cat_sel = request.args.getlist("cat") or cats
    q = request.args.get("q", "").strip()
    view = alerts[alerts["severity"].isin(sev_sel) & alerts["category"].isin(cat_sel)]
    if q:
        view = view[view["src_ip"].fillna("").str.contains(q, regex=False) | view["user"].fillna("").str.contains(q, regex=False)]

    selected, related, evidence = None, [], ""
    if len(view):
        pick = request.args.get("alert")
        match = view[view["id"] == pick]
        selected = (match if len(match) else view).iloc[0].to_dict()
        rel = events[events["src_ip"] == selected["src_ip"]] if selected["src_ip"] else events[events["user"] == selected["user"]]
        rel = rel[(rel["timestamp"] >= selected["first_seen"] - pd.Timedelta("1min")) &
                  (rel["timestamp"] <= selected["last_seen"] + pd.Timedelta("1min"))]
        related = rel[["timestamp", "source", "event_type", "raw"]].head(100).to_dict("records")
        evidence = json.dumps(selected["evidence"], indent=2)

    timeline = alerts.assign(h=pd.to_datetime(alerts["first_seen"]).dt.floor("1h"))["h"].value_counts().sort_index()
    top = max(timeline.max(), 1) if len(timeline) else 1
    return render_template(
        "index.html", error=error, events=len(events), total=len(alerts), alerts=view.to_dict("records"),
        selected=selected, related=related, evidence=evidence, sev_order=SEVERITY_ORDER, sev_sel=sev_sel,
        cats=cats, cat_sel=cat_sel, q=q, state=STATE,
        counts={s: int((alerts["severity"] == s).sum()) for s in SEVERITY_ORDER},
        sev_bars=_bars(alerts["severity"], SEVERITY_ORDER), cat_bars=_bars(alerts["category"]),
        timeline=[(f"{t:%d %b %H:00}", int(n), round(100 * n / top)) for t, n in timeline.items()][-48:],
    )


@app.post("/analyze")
def analyze_route():
    contamination = float(request.form.get("contamination", 0.03))
    files = [f for f in request.files.getlist("logs") if f.filename]
    try:
        if files:
            lines = [ln for f in files for ln in f.read().decode("utf-8", errors="ignore").splitlines()]
            run_analysis(lines, ", ".join(f.filename for f in files)[:80], contamination)
        else:
            run_analysis(generate_sample_logs(), "Demo data", contamination)
    except ValueError as e:
        return index_redirect(error=str(e))
    return index_redirect()


def index_redirect(**kw):
    from flask import redirect, url_for
    return redirect(url_for("index", **kw))


@app.route("/alerts.csv")
def download():
    if STATE["result"] is None:
        return index_redirect()
    alerts = STATE["result"][1]
    out = alerts.drop(columns=["evidence"]).assign(next_steps=alerts["next_steps"].map("; ".join))
    return Response(out.to_csv(index=False), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=sentinel_alerts.csv"})


if __name__ == "__main__":
    app.run(debug=False)
