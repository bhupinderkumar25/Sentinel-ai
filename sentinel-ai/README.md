# Sentinel AI – Intelligent Threat Detection

Reads system, web and network logs, flags unusual activity with rules **and** an Isolation Forest
anomaly model, ranks alerts by severity, and explains each one with suggested next steps.

## Run
```bash
pip install -r requirements.txt
python app.py                 # open http://127.0.0.1:5000 - demo data built in, or upload your own logs
python tests/test_pipeline.py # quick self-check
```

## Layout
| Module | Role |
|---|---|
| `app.py` + `templates/index.html` | Flask dashboard: alerts, charts, filters, explanations, CSV export |
| `sentinel/parsers.py` | Log parsing (auth/sshd+sudo, Nginx/Apache access, firewall key=value) -> one event table |
| `sentinel/rules.py` | Detection rules, auto-registered with `@rule("id")` |
| `sentinel/anomaly.py` | Per-IP, 10-minute windows -> Isolation Forest scores |
| `sentinel/scoring.py` | Severity = rule base + ML agreement + volume; Critical/High/Medium/Low |
| `sentinel/explain.py` | Short explanation + next steps per alert type |
| `sentinel/pipeline.py` | Glue: events -> findings -> ranked alerts |
| `sentinel/sample_data.py` | Synthetic logs with 9 injected attack scenarios |

## Add a detection rule
```python
# sentinel/rules.py
@rule("impossible_travel")
def impossible_travel(ev):
    ...                      # inspect the events DataFrame
    return [Finding("impossible_travel", "Account Compromise", "Impossible travel", 75,
                    first, last, count, user="alice", evidence={"countries": ["IN", "BR"]})]
```
Then add an explainer in `sentinel/explain.py` (`EXPLAINERS["impossible_travel"] = fn`); without one, a generic message is used.

## Add a log format
Write `parse_xxx(line, year) -> dict | None` in `parsers.py` and append it to `PARSERS`.

## Notes
* Explanations are template-based and fully offline; swap `explain()` for an LLM call if you want free-form text.
* Thresholds (e.g. 10 failures / 5 min) are constants at the top of each rule; tune them to your environment.
