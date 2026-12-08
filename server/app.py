"""
SentinelX central server.

  * POST /api/ingest           agents send snapshots here (agent token)
  * /api/...                   dashboard API (admin token)
  * /                          the admin dashboard

Run:  python -m uvicorn app:app --host 0.0.0.0 --port 8600   (from the server folder)
Tokens come from SENTINELX_AGENT_TOKEN / SENTINELX_ADMIN_TOKEN, or are generated
on first start and saved in data/config.json.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

import anomaly
import rules

BASE = Path(__file__).parent
DATA = Path(os.environ.get("SENTINELX_DATA", BASE / "data"))
DATA.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA / "sentinelx.db"
ONLINE_WINDOW = timedelta(seconds=int(os.environ.get("SENTINELX_ONLINE_SECONDS", 120)))
SEVERITY_WEIGHT = {"low": 2, "medium": 8, "high": 20, "critical": 40}
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


# ---------------------------------------------------------------- config

def load_tokens() -> tuple[str, str]:
    cfg_file = DATA / "config.json"
    cfg = json.loads(cfg_file.read_text()) if cfg_file.exists() else {}
    changed = False
    for key in ("agent_token", "admin_token"):
        if not cfg.get(key):
            cfg[key] = secrets.token_urlsafe(24)
            changed = True
    if changed:
        cfg_file.write_text(json.dumps(cfg, indent=2))
        print(f"[SentinelX] Generated tokens in {cfg_file}")
    return (os.environ.get("SENTINELX_AGENT_TOKEN") or cfg["agent_token"],
            os.environ.get("SENTINELX_ADMIN_TOKEN") or cfg["admin_token"])


AGENT_TOKEN, ADMIN_TOKEN = load_tokens()


# -------------------------------------------------------------- database

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS hosts(
  id TEXT PRIMARY KEY, hostname TEXT, os TEXT, ip TEXT, agent_version TEXT,
  users TEXT, elevated INTEGER, allow_actions INTEGER,
  first_seen TEXT, last_seen TEXT, report_count INTEGER DEFAULT 0, snapshot TEXT);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT UNIQUE, host_id TEXT NOT NULL,
  rule TEXT, source TEXT, severity TEXT, title TEXT, detail TEXT, action TEXT, key TEXT,
  username TEXT, process TEXT, status TEXT DEFAULT 'open',
  first_seen TEXT, last_seen TEXT, count INTEGER DEFAULT 1, note TEXT);
CREATE INDEX IF NOT EXISTS alerts_host ON alerts(host_id);
CREATE INDEX IF NOT EXISTS alerts_status ON alerts(status);
CREATE TABLE IF NOT EXISTS baseline(
  host_id TEXT, kind TEXT, value TEXT, first_seen TEXT, PRIMARY KEY(host_id, kind, value));
CREATE INDEX IF NOT EXISTS baseline_value ON baseline(kind, value);
CREATE TABLE IF NOT EXISTS conn_stats(host_id TEXT PRIMARY KEY, n INTEGER, mean REAL, m2 REAL);
CREATE TABLE IF NOT EXISTS suppressions(
  id INTEGER PRIMARY KEY AUTOINCREMENT, rule TEXT, key TEXT, host_id TEXT, created TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS actions(
  id INTEGER PRIMARY KEY AUTOINCREMENT, host_id TEXT, alert_id INTEGER, type TEXT, params TEXT,
  status TEXT DEFAULT 'pending', result TEXT, created TEXT, updated TEXT);
"""

_lock = threading.Lock()


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


with db() as _c:
    _c.executescript(SCHEMA)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------ auth

def _check(authorization: Optional[str], expected: str) -> None:
    token = (authorization or "").removeprefix("Bearer ").strip()
    if not token or not hmac.compare_digest(token, expected):
        raise HTTPException(401, "invalid or missing token")


def agent_auth(authorization: Optional[str] = Header(None)):
    _check(authorization, AGENT_TOKEN)


def admin_auth(authorization: Optional[str] = Header(None)):
    _check(authorization, ADMIN_TOKEN)


app = FastAPI(title="SentinelX", version="0.1.0")


# ---------------------------------------------------------------- ingest

def _suppressed(conn, host_id: str, f: dict) -> bool:
    return conn.execute(
        "SELECT 1 FROM suppressions WHERE rule=? AND key=? AND (host_id IS NULL OR host_id=?) LIMIT 1",
        (f["rule"], f.get("key", ""), host_id)).fetchone() is not None


@app.post("/api/ingest", dependencies=[Depends(agent_auth)])
async def ingest(request: Request):
    snap = await request.json()
    aid = str(snap.get("agent_id") or "")
    host = snap.get("host") or {}
    if not aid or not isinstance(snap.get("processes"), list):
        raise HTTPException(400, "malformed snapshot")
    ts = now()
    new_alerts = 0
    with _lock, db() as conn:
        row = conn.execute("SELECT report_count FROM hosts WHERE id=?", (aid,)).fetchone()
        count = (row["report_count"] if row else 0) + 1
        conn.execute(
            """INSERT INTO hosts(id, hostname, os, ip, agent_version, users, elevated, allow_actions,
                                 first_seen, last_seen, report_count, snapshot)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET hostname=excluded.hostname, os=excluded.os, ip=excluded.ip,
                 agent_version=excluded.agent_version, users=excluded.users, elevated=excluded.elevated,
                 allow_actions=excluded.allow_actions, last_seen=excluded.last_seen,
                 report_count=excluded.report_count, snapshot=excluded.snapshot""",
            (aid, host.get("hostname"), host.get("os"), host.get("ip"), snap.get("agent_version"),
             json.dumps(host.get("users", [])), int(bool(host.get("elevated"))),
             int(bool(snap.get("allow_actions"))), ts, ts, count, json.dumps(snap)))

        findings = [dict(f, source=f.get("source", "rule")) for f in rules.evaluate(snap)]
        findings += anomaly.evaluate(conn, aid, snap, count)

        for f in findings:
            if _suppressed(conn, aid, f):
                continue
            fp = hashlib.sha1(f"{aid}|{f['rule']}|{f.get('key')}".encode()).hexdigest()
            proc = f.get("process") or {}
            if conn.execute("SELECT 1 FROM alerts WHERE fingerprint=?", (fp,)).fetchone() is None:
                new_alerts += 1
            conn.execute(
                """INSERT INTO alerts(fingerprint, host_id, rule, source, severity, title, detail, action, key,
                                      username, process, first_seen, last_seen)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(fingerprint) DO UPDATE SET last_seen=excluded.last_seen, count=count+1""",
                (fp, aid, f["rule"], f["source"], f["severity"], f["title"], f["detail"], f.get("action"),
                 f.get("key"), proc.get("username"), json.dumps(proc) if proc else None, ts, ts))

        # Record results of actions the agent executed, then hand out pending ones.
        for r in snap.get("action_results") or []:
            conn.execute("UPDATE actions SET status=?, result=?, updated=? WHERE id=? AND host_id=?",
                         ("done" if r.get("ok") else "failed", r.get("message"), ts, r.get("id"), aid))
        pending = []
        if snap.get("allow_actions"):
            for a in conn.execute("SELECT * FROM actions WHERE host_id=? AND status='pending'", (aid,)):
                pending.append({"id": a["id"], "type": a["type"], **json.loads(a["params"])})
                conn.execute("UPDATE actions SET status='sent', updated=? WHERE id=?", (ts, a["id"]))
    return {"ok": True, "new_alerts": new_alerts, "actions": pending}


# ------------------------------------------------------------ admin API

def _host_summary(r, alert_stats) -> dict:
    last = datetime.fromisoformat(r["last_seen"])
    stats = alert_stats.get(r["id"], {})
    score = min(100, sum(SEVERITY_WEIGHT.get(s, 0) * n for s, n in stats.items()))
    return {
        "id": r["id"], "hostname": r["hostname"], "os": r["os"], "ip": r["ip"],
        "agent_version": r["agent_version"], "users": json.loads(r["users"] or "[]"),
        "elevated": bool(r["elevated"]), "allow_actions": bool(r["allow_actions"]),
        "first_seen": r["first_seen"], "last_seen": r["last_seen"],
        "online": datetime.now(timezone.utc) - last < ONLINE_WINDOW,
        "learning": r["report_count"] <= anomaly.LEARN_REPORTS, "report_count": r["report_count"],
        "risk": score, "open_alerts": stats,
    }


def _open_stats(conn) -> dict:
    out: dict = {}
    for r in conn.execute("SELECT host_id, severity, COUNT(*) n FROM alerts WHERE status IN ('open','acknowledged') GROUP BY 1,2"):
        out.setdefault(r["host_id"], {})[r["severity"]] = r["n"]
    return out


@app.get("/api/hosts", dependencies=[Depends(admin_auth)])
def list_hosts():
    with db() as conn:
        stats = _open_stats(conn)
        rows = conn.execute("SELECT id, hostname, os, ip, agent_version, users, elevated, allow_actions, "
                            "first_seen, last_seen, report_count FROM hosts").fetchall()
        hosts = [_host_summary(r, stats) for r in rows]
    return sorted(hosts, key=lambda h: (-h["risk"], h["hostname"] or ""))


@app.get("/api/hosts/{host_id}", dependencies=[Depends(admin_auth)])
def get_host(host_id: str):
    with db() as conn:
        r = conn.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone()
        if not r:
            raise HTTPException(404, "unknown host")
        h = _host_summary(r, _open_stats(conn))
        snap = json.loads(r["snapshot"] or "{}")
        h["snapshot"] = {k: snap.get(k, []) for k in ("processes", "connections", "startup", "tasks")}
        h["snapshot"]["collected_at"] = snap.get("collected_at")
        h["snapshot"]["host"] = snap.get("host", {})
        h["actions"] = [dict(a) for a in conn.execute(
            "SELECT * FROM actions WHERE host_id=? ORDER BY id DESC LIMIT 20", (host_id,))]
    return h


@app.get("/api/alerts", dependencies=[Depends(admin_auth)])
def list_alerts(status: str = "active", host: Optional[str] = None, severity: Optional[str] = None,
                limit: int = 300):
    q = "SELECT a.*, h.hostname FROM alerts a LEFT JOIN hosts h ON h.id=a.host_id WHERE 1=1"
    args: list = []
    if status == "active":
        q += " AND a.status IN ('open','acknowledged')"
    elif status != "all":
        q += " AND a.status=?"
        args.append(status)
    if host:
        q += " AND a.host_id=?"
        args.append(host)
    if severity:
        q += " AND a.severity=?"
        args.append(severity)
    q += " ORDER BY a.last_seen DESC LIMIT ?"
    args.append(min(limit, 1000))
    with db() as conn:
        rows = [dict(r) for r in conn.execute(q, args)]
    for r in rows:
        r["process"] = json.loads(r["process"]) if r["process"] else None
    rows.sort(key=lambda r: r["last_seen"], reverse=True)  # newest first within each group...
    rows.sort(key=lambda r: (r["status"] != "open", -SEVERITY_RANK.get(r["severity"], 0)))  # ...open, most severe first
    return rows


@app.get("/api/overview", dependencies=[Depends(admin_auth)])
def overview():
    with db() as conn:
        stats = _open_stats(conn)
        hosts = [_host_summary(r, stats) for r in conn.execute(
            "SELECT id, hostname, os, ip, agent_version, users, elevated, allow_actions, first_seen, "
            "last_seen, report_count FROM hosts")]
        sev = {r["severity"]: r["n"] for r in conn.execute(
            "SELECT severity, COUNT(*) n FROM alerts WHERE status IN ('open','acknowledged') GROUP BY 1")}
        day = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
        new24 = conn.execute("SELECT COUNT(*) FROM alerts WHERE first_seen>=?", (day,)).fetchone()[0]
    return {"hosts": len(hosts), "online": sum(h["online"] for h in hosts),
            "at_risk": sum(1 for h in hosts if h["risk"] >= 20), "open_by_severity": sev, "new_24h": new24}


class StatusChange(BaseModel):
    status: Literal["open", "acknowledged", "resolved", "false_positive"]
    note: Optional[str] = None
    suppress_scope: Optional[Literal["host", "fleet"]] = None


@app.post("/api/alerts/{alert_id}/status", dependencies=[Depends(admin_auth)])
def set_status(alert_id: int, body: StatusChange):
    with _lock, db() as conn:
        a = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if not a:
            raise HTTPException(404, "unknown alert")
        conn.execute("UPDATE alerts SET status=?, note=COALESCE(?, note) WHERE id=?",
                     (body.status, body.note, alert_id))
        if body.status == "false_positive" and body.suppress_scope:
            conn.execute("INSERT INTO suppressions(rule, key, host_id, created, reason) VALUES(?,?,?,?,?)",
                         (a["rule"], a["key"], a["host_id"] if body.suppress_scope == "host" else None,
                          now(), body.note))
    return {"ok": True}


class ActionRequest(BaseModel):
    type: Literal["kill_process"]
    pid: int
    name: str
    create_time: Optional[float] = None
    alert_id: Optional[int] = None


@app.post("/api/hosts/{host_id}/actions", dependencies=[Depends(admin_auth)])
def queue_action(host_id: str, body: ActionRequest):
    with _lock, db() as conn:
        h = conn.execute("SELECT allow_actions FROM hosts WHERE id=?", (host_id,)).fetchone()
        if not h:
            raise HTTPException(404, "unknown host")
        if not h["allow_actions"]:
            raise HTTPException(409, "this agent was not started with --allow-actions")
        params = {"pid": body.pid, "name": body.name, "create_time": body.create_time}
        cur = conn.execute("INSERT INTO actions(host_id, alert_id, type, params, created, updated) VALUES(?,?,?,?,?,?)",
                           (host_id, body.alert_id, body.type, json.dumps(params), now(), now()))
    return {"ok": True, "id": cur.lastrowid}


@app.get("/api/suppressions", dependencies=[Depends(admin_auth)])
def list_suppressions():
    with db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM suppressions ORDER BY id DESC")]


@app.delete("/api/suppressions/{sid}", dependencies=[Depends(admin_auth)])
def delete_suppression(sid: int):
    with _lock, db() as conn:
        conn.execute("DELETE FROM suppressions WHERE id=?", (sid,))
    return {"ok": True}


@app.get("/api/ping", dependencies=[Depends(admin_auth)])
def ping():
    return {"ok": True}


@app.get("/")
def dashboard():
    """Simple, plain-language admin panel (default)."""
    return FileResponse(BASE / "static" / "index.html")


@app.get("/advanced")
def dashboard_advanced():
    """Full expert console: processes, network, startup, scheduled tasks."""
    return FileResponse(BASE / "static" / "advanced.html")
