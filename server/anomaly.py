"""
Behavioural anomaly detection.

Rules (rules.py) catch known-bad patterns. This module catches the unknown:
things that are *new or unusual for this specific computer*, compared with
what it learned during its first reports, and cross-checked against the
rest of the fleet.

How it works
  1. Learning: for the first LEARN_REPORTS reports of a host, every program
     path, listening port and persistence entry is recorded as "normal".
     No anomaly alerts are raised while learning.
  2. Detection: afterwards, anything not in the host's baseline is flagged
     once, then added to the baseline so it does not alert again.
  3. Fleet rarity: a new program that no other monitored computer has ever
     run scores higher than one that is common across the fleet.
  4. Volume spike: the number of outbound internet connections is tracked
     with a running mean and variance (Welford's algorithm). A report far
     above the host's normal range (z-score > Z_LIMIT) is flagged.
"""
from __future__ import annotations

import math
import re
import sqlite3

from rules import _is_private

LEARN_REPORTS = 10
Z_LIMIT = 4.0
MIN_SPIKE = 25  # ignore spikes smaller than this many extra connections

_USER_DIR = re.compile(r"^([a-z]:\\users\\)[^\\]+", re.I)


def normalise_path(p: str) -> str:
    """c:\\users\\alice\\appdata\\x.exe -> c:\\users\\*\\appdata\\x.exe so paths compare across users/PCs."""
    return _USER_DIR.sub(r"\1*", p.lower())


def _items(snapshot: dict) -> dict[str, dict[str, dict]]:
    """value -> context, grouped by kind."""
    out: dict[str, dict[str, dict]] = {"exe": {}, "listen": {}, "persist": {}}
    procs = {p["pid"]: p for p in snapshot.get("processes", [])}
    for p in procs.values():
        if p.get("exe"):
            out["exe"].setdefault(normalise_path(p["exe"]), p)
    for c in snapshot.get("connections", []):
        if c.get("status") == "LISTEN" and c.get("laddr"):
            port = c["laddr"].rpartition(":")[2]
            p = procs.get(c.get("pid")) or {}
            key = f"{c['proto']}:{port}:{normalise_path(p.get('exe') or p.get('name') or '?')}"
            out["listen"].setdefault(key, {"conn": c, "proc": p})
    for s in snapshot.get("startup", []):
        out["persist"].setdefault(f"startup|{s.get('source')}|{s.get('name')}|{(s.get('command') or '').lower()}", s)
    for t in snapshot.get("tasks", []):
        out["persist"].setdefault(
            f"task|{t.get('path')}{t.get('name')}|{(t.get('execute') or '').lower()} {(t.get('arguments') or '').lower()}", t)
    return out


def _proc(p):
    return {k: p.get(k) for k in ("pid", "ppid", "name", "exe", "cmdline", "username", "create_time")} if p else None


def evaluate(db: sqlite3.Connection, host_id: str, snapshot: dict, report_count: int) -> list[dict]:
    learning = report_count <= LEARN_REPORTS
    findings: list[dict] = []
    items = _items(snapshot)
    fleet_size = db.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]

    for kind, values in items.items():
        if not values:
            continue
        known = {r[0] for r in db.execute(
            "SELECT value FROM baseline WHERE host_id=? AND kind=?", (host_id, kind))}
        new = [v for v in values if v not in known]
        db.executemany(
            "INSERT INTO baseline(host_id, kind, value, first_seen) VALUES(?,?,?,datetime('now')) "
            "ON CONFLICT(host_id, kind, value) DO NOTHING",
            [(host_id, kind, v) for v in new])
        # Startup/task inventory only arrives every few minutes; an empty list is not "everything new".
        if learning:
            continue
        for v in new:
            ctx = values[v]
            if kind == "exe":
                others = db.execute(
                    "SELECT COUNT(DISTINCT host_id) FROM baseline WHERE kind='exe' AND value=? AND host_id<>?",
                    (v, host_id)).fetchone()[0]
                system = v.startswith(("c:\\windows\\", "c:\\program files"))
                if system and others > 0:
                    continue  # new Windows/Program Files binary that other PCs already run: routine update
                rare = fleet_size >= 3 and others == 0
                sev = "medium" if (rare and not system) else "low"
                fleet_txt = (f" It has not been seen on any of the other {fleet_size - 1} monitored computers."
                             if fleet_size > 1 and others == 0 else
                             f" {others} other monitored computer(s) also run it." if others else "")
                findings.append({
                    "rule": "anomaly-new-program", "severity": sev,
                    "title": f"First time running on this PC: {ctx.get('name')}",
                    "detail": f"{ctx.get('exe')} was never seen on this computer during its learned baseline.{fleet_txt}",
                    "key": v, "process": _proc(ctx), "source": "anomaly",
                    "action": "Confirm the user installed or ran this on purpose. Unknown programs that nobody else in the organisation uses deserve a closer look.",
                })
            elif kind == "listen":
                p = ctx["proc"]
                port = ctx["conn"]["laddr"].rpartition(":")[2]
                findings.append({
                    "rule": "anomaly-new-listener", "severity": "medium",
                    "title": f"New open port {port} ({p.get('name') or 'unknown process'})",
                    "detail": f"{p.get('name') or 'A process'} started accepting network connections on {ctx['conn']['laddr']}, which this PC never did before. Backdoors and remote-control spyware open ports like this.",
                    "key": v, "process": _proc(p), "source": "anomaly",
                    "action": "Check whether the program is meant to be a server. Close the port or block it in Windows Firewall if not.",
                })
            elif kind == "persist":
                is_task = v.startswith("task|")
                name = ctx.get("name")
                findings.append({
                    "rule": "anomaly-new-persistence", "severity": "medium",
                    "title": f"New {'scheduled task' if is_task else 'startup program'}: {name}",
                    "detail": ("A new way to start automatically was added: "
                               + (f"{ctx.get('execute')} {ctx.get('arguments') or ''}" if is_task else (ctx.get('command') or ''))).strip()
                              + ". Spyware almost always installs itself to survive reboots.",
                    "key": v, "source": "anomaly",
                    "action": "Confirm it belongs to software the user installed. Remove it if unknown.",
                })

    # Outbound connection volume spike (Welford running statistics per host)
    ext = sum(1 for c in snapshot.get("connections", [])
              if c.get("status") == "ESTABLISHED" and c.get("raddr")
              and not _is_private(c["raddr"].rpartition(":")[0]))
    row = db.execute("SELECT n, mean, m2 FROM conn_stats WHERE host_id=?", (host_id,)).fetchone()
    n, mean, m2 = row if row else (0, 0.0, 0.0)
    if not learning and n >= LEARN_REPORTS:
        std = math.sqrt(m2 / (n - 1)) if n > 1 else 0.0
        z = (ext - mean) / std if std > 0 else (math.inf if ext - mean > MIN_SPIKE else 0)
        if z > Z_LIMIT and ext - mean >= MIN_SPIKE:
            findings.append({
                "rule": "anomaly-conn-spike", "severity": "medium",
                "title": f"Unusual burst of internet connections ({ext}, normally ~{mean:.0f})",
                "detail": f"This PC has {ext} open internet connections, {z:.1f} standard deviations above its normal level. This can indicate data being sent out, scanning, or a botnet client.",
                "key": f"spike:{int(ext // 25)}", "source": "anomaly",
                "action": "Open the host's Network tab and look for the process with the most connections.",
            })
    n += 1
    d = ext - mean
    mean += d / n
    m2 += d * (ext - mean)
    db.execute("INSERT INTO conn_stats(host_id, n, mean, m2) VALUES(?,?,?,?) "
               "ON CONFLICT(host_id) DO UPDATE SET n=excluded.n, mean=excluded.mean, m2=excluded.m2",
               (host_id, n, mean, m2))
    return findings
