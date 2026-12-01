"""Log parsing: turns raw lines into one unified event table.

Supported formats (auto-detected per line):
  * auth    - syslog-style sshd / sudo lines
  * web     - Apache/Nginx "combined" access log
  * network - firewall key=value lines (ACTION= SRC= DST= DPT= BYTES=)

To support a new format, write a ``parse_xxx(line, year)`` function that returns
a dict (or None) and add it to ``PARSERS``.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Callable, Iterable, Optional

import pandas as pd

COLUMNS = [
    "timestamp", "source", "host", "src_ip", "dst_ip", "user",
    "event_type", "status", "action", "port", "bytes", "path", "raw",
]

_AUTH = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-/.]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
_ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)")
_SUDO = re.compile(r"^(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.*)$")
_WEB = re.compile(
    r'^(?P<ip>[\d.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r"(?P<status>\d{3}) (?P<bytes>\d+|-)"
)
_NET = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\S*\s+(?P<rest>.*)$")
_KV = re.compile(r"(\w+)=(\S+)")


def parse_auth(line: str, year: int) -> Optional[dict]:
    m = _AUTH.match(line)
    if not m:
        return None
    msg = m["msg"]
    ts = datetime.strptime(f"{year} {m['mon']} {int(m['day'])} {m['time']}", "%Y %b %d %H:%M:%S")
    base = {"timestamp": ts, "source": "auth", "host": m["host"], "raw": line}
    if x := _FAILED.search(msg):
        return {**base, "event_type": "login_failed", "status": "fail", "user": x["user"], "src_ip": x["ip"]}
    if x := _ACCEPTED.search(msg):
        return {**base, "event_type": "login_success", "status": "success", "user": x["user"], "src_ip": x["ip"]}
    if m["proc"] == "sudo" and (x := _SUDO.match(msg)):
        return {**base, "event_type": "sudo", "status": "success", "user": x["user"], "path": x["cmd"].strip()}
    return None


def parse_web(line: str, year: int) -> Optional[dict]:
    m = _WEB.match(line)
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc).replace(tzinfo=None)
    return {
        "timestamp": ts, "source": "web", "host": "web", "src_ip": m["ip"],
        "event_type": "http_request", "status": m["status"],
        "bytes": 0 if m["bytes"] == "-" else int(m["bytes"]), "path": m["path"], "raw": line,
    }


def parse_network(line: str, year: int) -> Optional[dict]:
    m = _NET.match(line)
    if not m:
        return None
    kv = dict(_KV.findall(m["rest"]))
    if "SRC" not in kv:
        return None
    return {
        "timestamp": datetime.fromisoformat(m["ts"].replace(" ", "T")), "source": "network",
        "host": "firewall", "src_ip": kv["SRC"], "dst_ip": kv.get("DST"),
        "event_type": "connection", "action": kv.get("ACTION"),
        "port": int(kv["DPT"]) if "DPT" in kv else None,
        "bytes": int(kv["BYTES"]) if "BYTES" in kv else None, "raw": line,
    }


PARSERS: list[Callable[[str, int], Optional[dict]]] = [parse_web, parse_network, parse_auth]


def parse_lines(lines: Iterable[str], year: int | None = None) -> pd.DataFrame:
    """Parse raw log lines into a unified, time-sorted DataFrame."""
    year = year or datetime.now().year
    rows, skipped = [], 0
    for line in lines:
        line = line.rstrip("\n")
        if not line.strip():
            continue
        for parser in PARSERS:
            try:
                row = parser(line, year)
            except (ValueError, KeyError):
                row = None
            if row:
                rows.append(row)
                break
        else:
            skipped += 1
    df = pd.DataFrame(rows).reindex(columns=COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    for c in ("port", "bytes"):
        df[c] = pd.to_numeric(df[c], errors="coerce")
    df = df.sort_values("timestamp").reset_index(drop=True)
    df.attrs["skipped"] = skipped
    return df
