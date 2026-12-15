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
import commands as cmdan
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
CREATE TABLE IF NOT EXISTS commands(
  id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT UNIQUE, host_id TEXT NOT NULL,
  source TEXT, pid INTEGER, create_time REAL, name TEXT, exe TEXT, cmdline TEXT, username TEXT,
  ancestry TEXT, origin_kind TEXT, origin_label TEXT, verdict TEXT, what TEXT, reasons TEXT, score INTEGER,
  running INTEGER DEFAULT 0, status TEXT DEFAULT 'new', count INTEGER DEFAULT 1,
  started_at TEXT, first_seen TEXT, last_seen TEXT);
CREATE INDEX IF NOT EXISTS commands_host ON commands(host_id, last_seen);
CREATE INDEX IF NOT EXISTS commands_verdict ON commands(verdict);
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
    # Columns added after the first release (CREATE TABLE IF NOT EXISTS won't add them).
    for _col in ("capture TEXT",):
        try:
            _c.execute(f"ALTER TABLE hosts ADD COLUMN {_col}")
        except sqlite3.OperationalError:
            pass  # already there
    try:
        _c.execute("ALTER TABLE commands ADD COLUMN access_kind TEXT")
    except sqlite3.OperationalError:
        pass


def _backfill_access() -> None:
    """Older rows have no remote-access group yet: work it out from what was stored."""
    with db() as conn:
        rows = conn.execute("SELECT id, source, name, cmdline, exe, ancestry, origin_kind FROM commands "
                            "WHERE access_kind IS NULL").fetchall()
        for r in rows:
            ev = {"source": r["source"], "name": r["name"], "cmdline": r["cmdline"], "exe": r["exe"],
                  "ancestry": json.loads(r["ancestry"] or "[]")}
            kind = "control" if r["origin_kind"] == "remote" else cmdan.analyse(ev, {})["access"]
            conn.execute("UPDATE commands SET access_kind=? WHERE id=?", (kind or "", r["id"]))


_backfill_access()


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
    light = bool(snap.get("light"))
    if not aid or (not light and not isinstance(snap.get("processes"), list)):
        raise HTTPException(400, "malformed snapshot")
    ts = now()
    new_alerts = 0
    with _lock, db() as conn:
        row = conn.execute("SELECT report_count, users FROM hosts WHERE id=?", (aid,)).fetchone()
        if light:
            if row is None:  # quick check-in before the first full report: just hand back nothing
                return {"ok": True, "new_alerts": 0, "actions": []}
            conn.execute("UPDATE hosts SET last_seen=?, allow_actions=? WHERE id=?",
                         (ts, int(bool(snap.get("allow_actions"))), aid))
            users = json.loads(row["users"] or "[]")
            new_alerts += _ingest_commands(conn, aid, snap, users, ts)
            return {"ok": True, "new_alerts": new_alerts, "actions": _exchange_actions(conn, aid, snap, ts)}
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
        if isinstance(snap.get("capture"), dict):
            conn.execute("UPDATE hosts SET capture=? WHERE id=?", (json.dumps(snap["capture"]), aid))

        findings = [dict(f, source=f.get("source", "rule")) for f in rules.evaluate(snap)]
        findings += anomaly.evaluate(conn, aid, snap, count)
        new_alerts += sum(_raise_alert(conn, aid, f, ts) for f in findings)
        new_alerts += _ingest_commands(conn, aid, snap, host.get("users", []), ts)
        if count % 100 == 0:  # keep the command log small: everyday commands are kept for 7 days
            week = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat(timespec="seconds")
            conn.execute("DELETE FROM commands WHERE host_id=? AND verdict='normal' AND last_seen<?", (aid, week))
        pending = _exchange_actions(conn, aid, snap, ts)
    return {"ok": True, "new_alerts": new_alerts, "actions": pending}


def _raise_alert(conn, aid: str, f: dict, ts: str) -> int:
    """Insert or refresh one alert. Returns 1 if it is new."""
    if _suppressed(conn, aid, f):
        return 0
    fp = hashlib.sha1(f"{aid}|{f['rule']}|{f.get('key')}".encode()).hexdigest()
    proc = f.get("process") or {}
    is_new = conn.execute("SELECT 1 FROM alerts WHERE fingerprint=?", (fp,)).fetchone() is None
    conn.execute(
        """INSERT INTO alerts(fingerprint, host_id, rule, source, severity, title, detail, action, key,
                              username, process, first_seen, last_seen)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(fingerprint) DO UPDATE SET last_seen=excluded.last_seen, count=count+1""",
        (fp, aid, f["rule"], f.get("source", "rule"), f["severity"], f["title"], f["detail"], f.get("action"),
         f.get("key"), proc.get("username"), json.dumps(proc) if proc else None, ts, ts))
    return int(is_new)


def _remote_sessions(users: list) -> dict[str, str]:
    """Signed-in users whose session comes from another machine (Remote Desktop): name -> address."""
    out = {}
    for u in users or []:
        h = (u.get("host") or "").strip()
        if h and h.lower() not in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
            out[(u.get("name") or "").lower()] = h
    return out


# Parents too generic to trust: trusting them would trust nearly everything.
UNTRUSTABLE = {"explorer.exe", "services.exe", "svchost.exe", "cmd.exe", "powershell.exe", "pwsh.exe",
               "conhost.exe", "wininit.exe", "winlogon.exe", "userinit.exe", "system", "wsmprovhost.exe",
               "winrshost.exe", "psexesvc.exe", "paexesvc.exe", "sshd.exe", "wmiprvse.exe", "windowsterminal.exe",
               "bash.exe", "wsl.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe"}


def trust_candidate(ancestry: list) -> Optional[str]:
    """The nearest parent program a person could reasonably say 'I trust everything this runs'
    about, e.g. a developer tool or an IT management agent. Never a shell or Windows itself."""
    for a in ancestry or []:
        n = (a.get("name") or "").lower()
        if n and n not in UNTRUSTABLE:
            return n
    return None


def _trusted_parents(conn, aid: str) -> set[str]:
    return {r["key"] for r in conn.execute(
        "SELECT key FROM suppressions WHERE rule='trusted-parent' AND (host_id IS NULL OR host_id=?)", (aid,))}


def _ingest_commands(conn, aid: str, snap: dict, users: list, ts: str) -> int:
    new_alerts = 0
    remote = _remote_sessions(users)
    trusted = _trusted_parents(conn, aid)
    for ev in snap.get("commands") or []:
        if not isinstance(ev, dict):
            continue
        src = ev.get("source") if ev.get("source") in ("history", "pslog") else "process"
        if src == "process":
            fp_src = f"{aid}|p|{ev.get('pid')}|{round(float(ev.get('create_time') or 0), 1)}"
        elif src == "pslog":  # PowerShell event log: one row per log record
            fp_src = f"{aid}|ps|{ev.get('record')}"
        else:
            fp_src = f"{aid}|h|{ev.get('username')}|{ev.get('cmdline')}"
        fp = hashlib.sha1(fp_src.encode()).hexdigest()
        existing = conn.execute("SELECT id FROM commands WHERE fingerprint=?", (fp,)).fetchone()
        if existing:
            conn.execute("UPDATE commands SET last_seen=?, count=count+1 WHERE id=?", (ts, existing["id"]))
            continue
        r = cmdan.analyse(ev, remote)
        started = (datetime.fromtimestamp(float(ev["create_time"]), timezone.utc).isoformat(timespec="seconds")
                   if ev.get("create_time") else ts)
        # Started by a program the admin chose to trust? Record it, but don't raise anything.
        # Remote commands are never auto-trusted.
        chain = {(a.get("name") or "").lower() for a in ev.get("ancestry") or []}
        is_trusted = r["origin"]["kind"] != "remote" and bool(chain & trusted)
        cur = conn.execute(
            """INSERT INTO commands(fingerprint, host_id, source, pid, create_time, name, exe, cmdline, username,
                 ancestry, origin_kind, origin_label, verdict, what, reasons, score, running, status, started_at,
                 first_seen, last_seen, access_kind) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (fp, aid, src, ev.get("pid"), ev.get("create_time"), ev.get("name"), ev.get("exe"),
             ev.get("cmdline"), ev.get("username"), json.dumps(ev.get("ancestry") or []),
             r["origin"]["kind"], r["origin"]["label"], r["verdict"], r["what"], json.dumps(r["reasons"]),
             r["score"], int(src == "process"), "trusted" if is_trusted else "new", started, ts, ts,
             r["access"] or ""))
        # Threats, and anything that arrived from another computer, also go on the main alert list.
        # Screen sharing / opening a way in: also an alert, so nobody misses someone getting in.
        if not is_trusted and r["access"] in ("screen", "door") and r["verdict"] != "threat"                 and r["origin"]["kind"] not in ("remote", "document"):
            new_alerts += _raise_alert(conn, aid, {
                "rule": "command-remote-access", "severity": "medium", "source": "command",
                "title": ("Screen sharing or remote control started" if r["access"] == "screen"
                          else "Remote access was switched on"),
                "detail": f"{r['what']} {r['origin']['label']}. " + " ".join(r["reasons"]),
                "action": "Open the Commands page. If you don't know who is connecting, stop it.",
                "key": f"cmd:{cur.lastrowid}",
                "process": {k: ev.get(k) for k in ("pid", "ppid", "name", "exe", "cmdline", "username", "create_time")}
                           if src == "process" else None,
            }, ts)
        if not is_trusted and (r["verdict"] == "threat" or r["origin"]["kind"] in ("remote", "document")):
            outside = r["origin"]["kind"] in ("remote", "document")
            sev = ("critical" if outside else "high") if r["verdict"] == "threat" else "medium"
            proc = {k: ev.get(k) for k in ("pid", "ppid", "name", "exe", "cmdline", "username", "create_time")}
            new_alerts += _raise_alert(conn, aid, {
                "rule": "command-threat" if r["verdict"] == "threat" else "command-remote",
                "severity": sev, "source": "command",
                "title": (f"Dangerous command: {r['what']}" if r["verdict"] == "threat"
                          else f"Command run from another computer: {ev.get('name')}"),
                "detail": f"{r['what']} {r['origin']['label']}. " + " ".join(r["reasons"]),
                "action": "Open the Commands page to see the full command. If nobody you trust ran it, stop it and disconnect the computer from the network.",
                "key": f"cmd:{cur.lastrowid}", "process": proc if src == "process" else None,
            }, ts)
    # Which reported commands are still running (sent by the agent on every check-in).
    if "running_commands" in snap:
        alive = {(int(p), round(float(c or 0), 1)) for p, c in snap.get("running_commands") or []}
        for row in conn.execute("SELECT id, pid, create_time FROM commands WHERE host_id=? AND running=1",
                                (aid,)).fetchall():
            if (row["pid"], round(float(row["create_time"] or 0), 1)) not in alive:
                conn.execute("UPDATE commands SET running=0 WHERE id=?", (row["id"],))
    return new_alerts


def _exchange_actions(conn, aid: str, snap: dict, ts: str) -> list[dict]:
    """Record results of actions the agent executed, then hand out pending ones."""
    for r in snap.get("action_results") or []:
        conn.execute("UPDATE actions SET status=?, result=?, updated=? WHERE id=? AND host_id=?",
                     ("done" if r.get("ok") else "failed", r.get("message"), ts, r.get("id"), aid))
    pending = []
    if snap.get("allow_actions"):
        for a in conn.execute("SELECT * FROM actions WHERE host_id=? AND status='pending'", (aid,)).fetchall():
            pending.append({"id": a["id"], "type": a["type"], **json.loads(a["params"])})
            conn.execute("UPDATE actions SET status='sent', updated=? WHERE id=?", (ts, a["id"]))
    return pending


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
        "capture": json.loads(r["capture"]) if "capture" in r.keys() and r["capture"] else None,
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
        rows = conn.execute("SELECT id, hostname, os, ip, agent_version, users, elevated, allow_actions, capture, "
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
    tree: bool = False  # also stop everything the process started


@app.post("/api/hosts/{host_id}/actions", dependencies=[Depends(admin_auth)])
def queue_action(host_id: str, body: ActionRequest):
    with _lock, db() as conn:
        h = conn.execute("SELECT allow_actions FROM hosts WHERE id=?", (host_id,)).fetchone()
        if not h:
            raise HTTPException(404, "unknown host")
        if not h["allow_actions"]:
            raise HTTPException(409, "this agent was not started with --allow-actions")
        params = {"pid": body.pid, "name": body.name, "create_time": body.create_time, "tree": body.tree}
        cur = conn.execute("INSERT INTO actions(host_id, alert_id, type, params, created, updated) VALUES(?,?,?,?,?,?)",
                           (host_id, body.alert_id, body.type, json.dumps(params), now(), now()))
    return {"ok": True, "id": cur.lastrowid}


@app.get("/api/actions/{action_id}", dependencies=[Depends(admin_auth)])
def get_action(action_id: int):
    with db() as conn:
        a = conn.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone()
    if not a:
        raise HTTPException(404, "unknown action")
    return dict(a)


VERDICT_RANK = {"threat": 3, "suspicious": 2, "normal": 1}


@app.get("/api/commands", dependencies=[Depends(admin_auth)])
def list_commands(host: Optional[str] = None, verdict: Optional[str] = None, q: Optional[str] = None,
                  origin: Optional[str] = None, access: Optional[str] = None,
                  include_reviewed: bool = True, limit: int = 500):
    sql = ("SELECT c.*, h.hostname, h.allow_actions, h.last_seen AS host_last_seen "
           "FROM commands c LEFT JOIN hosts h ON h.id=c.host_id WHERE 1=1")
    args: list = []
    if host:
        sql += " AND c.host_id=?"
        args.append(host)
    if verdict in VERDICT_RANK:
        sql += " AND c.verdict=?"
        args.append(verdict)
    if origin:
        sql += " AND c.origin_kind=?"
        args.append(origin)
    if access == "any":
        sql += " AND c.access_kind<>''"
    elif access in cmdan.ACCESS_KINDS:
        sql += " AND c.access_kind=?"
        args.append(access)
    if not include_reviewed:
        sql += " AND c.status='new'"
    if q:
        sql += " AND (c.cmdline LIKE ? OR c.what LIKE ? OR c.name LIKE ? OR c.username LIKE ?)"
        args += [f"%{q}%"] * 4
    sql += " ORDER BY c.started_at DESC, c.id DESC LIMIT ?"
    args.append(max(1, min(limit, 2000)))
    with db() as conn:
        rows = [dict(r) for r in conn.execute(sql, args)]
        running_hosts = {(r["host_id"], r["pid"]): dict(r) for r in conn.execute(
            "SELECT host_id, pid, name, create_time FROM commands WHERE running=1 AND source='process'")}
        counts = {r["verdict"]: r["n"] for r in conn.execute(
            "SELECT verdict, COUNT(*) n FROM commands WHERE (status='new' OR verdict='normal')"
            + (" AND host_id=?" if host else "") + " GROUP BY 1", ([host] if host else []))}
        # Remote-access commands per group, and how many are still waiting for a look.
        access_counts = {r["access_kind"]: {"all": r["n"], "open": r["open"]} for r in conn.execute(
            "SELECT access_kind, COUNT(*) n, SUM(status='new' AND verdict<>'normal') open FROM commands "
            "WHERE access_kind<>''" + (" AND host_id=?" if host else "") + " GROUP BY 1", ([host] if host else []))}
    cutoff = datetime.now(timezone.utc) - ONLINE_WINDOW
    for r in rows:
        r["ancestry"] = json.loads(r["ancestry"] or "[]")
        r["reasons"] = json.loads(r["reasons"] or "[]")
        r["trust_candidate"] = trust_candidate(r["ancestry"]) if r["origin_kind"] != "remote" else None
        # What the Stop button acts on. A program: itself. A PowerShell command from the event log
        # has no program of its own, so: the PowerShell window or remote session that ran it,
        # if SentinelX saw that session start and it is still running.
        r["stop"] = None
        if r["source"] == "process" and r["running"]:
            r["stop"] = {"pid": r["pid"], "name": r["name"], "create_time": r["create_time"], "what": "command"}
        elif r["source"] == "pslog" and r["ancestry"]:
            sess = r["ancestry"][0]
            live = running_hosts.get((r["host_id"], sess.get("pid")))
            if live and (live["name"] or "").lower() == (sess.get("name") or "").lower():
                r["stop"] = {"pid": live["pid"], "name": live["name"], "create_time": live["create_time"],
                             "what": "remote session" if r["origin_kind"] == "remote" else "PowerShell window"}
        r["host_online"] = bool(r["host_last_seen"]) and datetime.fromisoformat(r["host_last_seen"]) > cutoff
        r["allow_actions"] = bool(r["allow_actions"])
    return {"commands": rows, "open_counts": counts, "access_counts": access_counts}


class CommandStatus(BaseModel):
    status: Literal["new", "safe", "handled"]


@app.post("/api/commands/{command_id}/status", dependencies=[Depends(admin_auth)])
def set_command_status(command_id: int, body: CommandStatus):
    with _lock, db() as conn:
        if not conn.execute("SELECT 1 FROM commands WHERE id=?", (command_id,)).fetchone():
            raise HTTPException(404, "unknown command")
        conn.execute("UPDATE commands SET status=? WHERE id=?", (body.status, command_id))
    return {"ok": True}


class TrustRequest(BaseModel):
    scope: Literal["host", "fleet"]


@app.post("/api/commands/{command_id}/trust", dependencies=[Depends(admin_auth)])
def trust_parent(command_id: int, body: TrustRequest):
    """Trust every command started by this command's parent program (e.g. a developer tool),
    on this computer or on all of them. Clears the matching open commands and their alerts."""
    with _lock, db() as conn:
        c = conn.execute("SELECT * FROM commands WHERE id=?", (command_id,)).fetchone()
        if not c:
            raise HTTPException(404, "unknown command")
        if c["origin_kind"] == "remote":
            raise HTTPException(409, "commands sent from another computer can't be trusted automatically")
        parent = trust_candidate(json.loads(c["ancestry"] or "[]"))
        if not parent:
            raise HTTPException(409, "no specific program to trust for this command")
        host_id = c["host_id"] if body.scope == "host" else None
        if not conn.execute("SELECT 1 FROM suppressions WHERE rule='trusted-parent' AND key=? AND host_id IS ?",
                            (parent, host_id)).fetchone():
            conn.execute("INSERT INTO suppressions(rule, key, host_id, created, reason) VALUES('trusted-parent',?,?,?,?)",
                         (parent, host_id, now(), "commands started by this program are trusted"))
        q = "SELECT id, ancestry FROM commands WHERE status='new' AND origin_kind<>'remote'"
        args: list = []
        if host_id:
            q += " AND host_id=?"
            args.append(host_id)
        cleared = 0
        for row in conn.execute(q, args).fetchall():
            if parent in {(a.get("name") or "").lower() for a in json.loads(row["ancestry"] or "[]")}:
                conn.execute("UPDATE commands SET status='trusted' WHERE id=?", (row["id"],))
                conn.execute("UPDATE alerts SET status='false_positive', note='trusted program' "
                             "WHERE key=? AND status IN ('open','acknowledged')", (f"cmd:{row['id']}",))
                cleared += 1
    return {"ok": True, "program": parent, "cleared": cleared}


@app.get("/api/trusted-programs", dependencies=[Depends(admin_auth)])
def trusted_programs():
    with db() as conn:
        return [dict(r) | {"hostname": r["hostname"]} for r in conn.execute(
            "SELECT s.id, s.key AS program, s.host_id, s.created, h.hostname FROM suppressions s "
            "LEFT JOIN hosts h ON h.id=s.host_id WHERE s.rule='trusted-parent' ORDER BY s.id DESC")]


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


@app.get("/commands")
def dashboard_commands():
    """Every command run on the monitored computers, explained, with threats on top."""
    return FileResponse(BASE / "static" / "commands.html")


@app.get("/advanced")
def dashboard_advanced():
    """Full expert console: processes, network, startup, scheduled tasks."""
    return FileResponse(BASE / "static" / "advanced.html")
