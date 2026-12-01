"""Synthetic demo logs: normal traffic plus several injected attack scenarios."""
from __future__ import annotations

from datetime import datetime, timedelta

import numpy as np


def generate_sample_logs(seed: int = 7, day: datetime = datetime(2026, 12, 1)) -> list[str]:
    rng = np.random.default_rng(seed)
    out: list[tuple[datetime, str]] = []

    def at(h=0, m=0, s=0):
        return day + timedelta(hours=h, minutes=m, seconds=s)

    def rnd(lo_h, hi_h):
        return day + timedelta(seconds=float(rng.uniform(lo_h * 3600, hi_h * 3600)))

    def auth(ts, msg, host="srv-01", proc="sshd"):
        out.append((ts, f"{ts:%b} {ts.day:2d} {ts:%H:%M:%S} {host} {proc}[{rng.integers(1000, 9999)}]: {msg}"))

    def web(ts, ip, path, status, size):
        out.append((ts, f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "GET {path} HTTP/1.1" {status} {size} "-" "Mozilla/5.0"'))

    def net(ts, src, dst, dport, nbytes, action="ALLOW"):
        out.append((ts, f"{ts:%Y-%m-%dT%H:%M:%S} FW ACTION={action} SRC={src} DST={dst} PROTO=TCP DPT={dport} BYTES={nbytes}"))

    users = ["alice", "bob", "carol", "dave"]

    # ---- normal behaviour
    for _ in range(120):
        u = users[rng.integers(0, 4)]
        auth(rnd(8, 18), f"Accepted password for {u} from 10.0.0.{rng.integers(10, 40)} port {rng.integers(30000, 60000)} ssh2")
    for _ in range(18):
        u = users[rng.integers(0, 4)]
        auth(rnd(8, 18), f"Failed password for {u} from 10.0.0.{rng.integers(10, 40)} port {rng.integers(30000, 60000)} ssh2")
    for _ in range(12):
        auth(rnd(9, 17), "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update", proc="sudo")
    clients = [f"81.2.{rng.integers(1, 60)}.{rng.integers(1, 250)}" for _ in range(40)]
    paths = ["/", "/products", "/products/42", "/api/items", "/cart", "/about", "/static/app.js"]
    for _ in range(1500):
        status = int(rng.choice([200, 200, 200, 200, 304, 301, 404]))
        web(rnd(6, 23), clients[rng.integers(0, 40)], paths[rng.integers(0, len(paths))], status, int(rng.integers(300, 40000)))
    for _ in range(800):
        net(rnd(0, 24), f"10.0.0.{rng.integers(10, 40)}", f"93.184.{rng.integers(1, 200)}.{rng.integers(1, 250)}",
            int(rng.choice([443, 443, 80, 53])), int(rng.lognormal(9, 1)))

    # ---- attack scenarios
    for i in range(60):                                            # SSH brute force
        auth(at(2, 10, i * 4), f"Failed password for {'root' if i % 3 else 'admin'} from 203.0.113.45 port {40000 + i} ssh2")
    for i in range(12):                                            # compromise after guessing
        auth(at(3, 30, i * 30), f"Failed password for dave from 198.51.100.23 port {41000 + i} ssh2")
    auth(at(3, 37), "Accepted password for dave from 198.51.100.23 port 41500 ssh2")
    auth(at(3, 40), "dave : TTY=pts/1 ; PWD=/home/dave ; USER=root ; COMMAND=/bin/bash", proc="sudo")
    for i in range(24):                                            # password spray
        auth(at(14, 5, i * 7), f"Failed password for invalid user user{i:02d} from 192.0.2.77 port {42000 + i} ssh2")
    for i, port in enumerate(rng.choice(np.arange(1, 10000), 40, replace=False)):   # port scan
        net(at(11, 20, i * 2), "203.0.113.99", "10.0.0.5", int(port), 60, action="DROP")
    sqli = ["/products?id=1'%20OR%20'1'='1", "/search?q=<script>alert(1)</script>", "/download?file=../../etc/passwd",
            "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users--"]
    for i in range(16):                                            # web attacks
        web(at(16, 0, i * 9), "198.51.100.77", sqli[i % 4], 500 if i % 2 else 200, 900)
    recon = ["/admin", "/.env", "/wp-login.php", "/.git/config", "/phpmyadmin", "/backup.zip", "/config.php"]
    for i in range(60):                                            # web recon
        web(at(9, 30, i * 4), "192.0.2.150", recon[i % len(recon)], 404, 150)
    for i in range(15):                                            # data exfiltration
        net(at(1, i), "10.0.0.23", "45.33.32.156", 443, 32_000_000)
    auth(at(3, 5), "Accepted publickey for root from 198.51.100.200 port 50000 ssh2")   # off-hours root

    out.sort(key=lambda x: x[0])
    return [line for _, line in out]
