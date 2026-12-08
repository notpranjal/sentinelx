"""
SentinelX endpoint agent (Windows).

Collects security-relevant telemetry from this computer and sends it to the
SentinelX server. It only reads system state; it never changes anything unless
it was started with --allow-actions AND an administrator queued an action
(currently: terminate one specific process) from the dashboard.

What it collects each cycle:
  * host info (hostname, OS, signed-in Windows users, boot time)
  * running processes (pid, parent, name, path, command line, owning user, CPU/RAM)
  * network connections (local/remote address, state, owning pid)
Every --inventory-interval seconds it also collects:
  * startup programs (registry Run/RunOnce keys and Startup folders)
  * non-Microsoft scheduled tasks

Usage:
  python sentinel_agent.py --server http://SERVER:8600 --token <agent token>
Run it from an elevated prompt to see processes/connections of all users.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import psutil
import requests

AGENT_VERSION = "0.1.0"
IS_WINDOWS = sys.platform == "win32"
if IS_WINDOWS:
    import winreg

STATE_DIR = Path(os.environ.get("PROGRAMDATA", Path.home())) / "SentinelX"
MAX_CMDLINE = 1500


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def agent_id() -> str:
    """A stable id for this computer, stored so it survives restarts and renames."""
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        f = STATE_DIR / "agent_id"
        if f.exists():
            return f.read_text().strip()
        new = str(uuid.uuid4())
        f.write_text(new)
        return new
    except OSError:
        # No write access to ProgramData: fall back to the user profile.
        f = Path.home() / ".sentinelx_agent_id"
        if f.exists():
            return f.read_text().strip()
        new = str(uuid.uuid4())
        f.write_text(new)
        return new


# ---------------------------------------------------------------- collectors

def collect_host() -> dict:
    users = []
    for u in psutil.users():
        users.append({"name": u.name, "terminal": u.terminal, "host": u.host,
                      "started": datetime.fromtimestamp(u.started, timezone.utc).isoformat()})
    ip = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))  # no packet is sent; picks the outbound interface
        ip = s.getsockname()[0]
        s.close()
    except OSError:
        pass
    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "ip": ip,
        "boot_time": datetime.fromtimestamp(psutil.boot_time(), timezone.utc).isoformat(),
        "users": users,
        "elevated": is_elevated(),
        "cpu_percent": psutil.cpu_percent(interval=None),
        "mem_percent": psutil.virtual_memory().percent,
    }


def is_elevated() -> bool:
    if not IS_WINDOWS:
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def collect_processes() -> list[dict]:
    out = []
    attrs = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time",
             "cpu_percent", "memory_info"]
    for p in psutil.process_iter(attrs, ad_value=None):
        i = p.info
        cmd = " ".join(i["cmdline"]) if i.get("cmdline") else None
        mem = i.get("memory_info")
        out.append({
            "pid": i["pid"],
            "ppid": i.get("ppid"),
            "name": i.get("name") or "",
            "exe": i.get("exe"),
            "cmdline": cmd[:MAX_CMDLINE] if cmd else None,
            "username": i.get("username"),
            "create_time": i.get("create_time"),
            "cpu": round(i["cpu_percent"], 1) if i.get("cpu_percent") is not None else None,
            "mem_mb": round(mem.rss / 1048576, 1) if mem else None,
        })
    return out


def collect_connections() -> list[dict]:
    out = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return out
    for c in conns:
        out.append({
            "pid": c.pid,
            "proto": "tcp" if c.type == socket.SOCK_STREAM else "udp",
            "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else None,
            "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else None,
            "status": c.status,
        })
    return out


RUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]


def collect_startup() -> list[dict]:
    if not IS_WINDOWS:
        return []
    items = []
    hives = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
    for hive_name, path in RUN_KEYS:
        try:
            with winreg.OpenKey(hives[hive_name], path) as k:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    items.append({"source": f"{hive_name}\\{path}", "name": name, "command": str(value)})
                    i += 1
        except OSError:
            continue
    folders = [
        Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
        Path(os.environ.get("PROGRAMDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
    ]
    for folder in folders:
        if folder.is_dir():
            for f in folder.iterdir():
                if f.name.lower() != "desktop.ini":
                    items.append({"source": str(folder), "name": f.name, "command": str(f)})
    return items


def collect_tasks() -> list[dict]:
    """Non-Microsoft scheduled tasks, via PowerShell (locale-independent JSON)."""
    if not IS_WINDOWS:
        return []
    ps = (
        "Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } | "
        "ForEach-Object { [pscustomobject]@{ name=$_.TaskName; path=$_.TaskPath; state=[string]$_.State; "
        "author=$_.Author; execute=(($_.Actions | ForEach-Object { $_.Execute }) -join ' | '); "
        "arguments=(($_.Actions | ForEach-Object { $_.Arguments }) -join ' | ') } } | ConvertTo-Json -Compress"
    )
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                           capture_output=True, text=True, timeout=60,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        data = json.loads(r.stdout) if r.stdout.strip() else []
        return data if isinstance(data, list) else [data]
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        return []


# ----------------------------------------------------------- remote actions

def run_action(action: dict) -> dict:
    """Execute one admin-queued action. Only 'kill_process' exists, and it is
    refused unless the pid still belongs to the same process (name + start time),
    so a reused pid can never be killed by mistake."""
    result = {"id": action.get("id"), "ok": False, "message": ""}
    if action.get("type") != "kill_process":
        result["message"] = "unsupported action"
        return result
    try:
        p = psutil.Process(int(action["pid"]))
        if p.name().lower() != str(action.get("name", "")).lower():
            result["message"] = "pid now belongs to a different process; refused"
        elif action.get("create_time") and abs(p.create_time() - float(action["create_time"])) > 1:
            result["message"] = "process was restarted since the alert; refused"
        else:
            p.terminate()
            p.wait(timeout=5)
            result.update(ok=True, message="process terminated")
    except psutil.NoSuchProcess:
        result.update(ok=True, message="process had already exited")
    except psutil.AccessDenied:
        result["message"] = "access denied (run the agent elevated)"
    except Exception as e:  # report, never crash the agent
        result["message"] = f"error: {e}"
    return result


# -------------------------------------------------------------------- main

def main() -> None:
    ap = argparse.ArgumentParser(description="SentinelX Windows agent")
    ap.add_argument("--server", default=os.environ.get("SENTINELX_SERVER", "http://127.0.0.1:8600"))
    ap.add_argument("--token", default=os.environ.get("SENTINELX_AGENT_TOKEN"))
    ap.add_argument("--interval", type=int, default=30, help="seconds between reports")
    ap.add_argument("--inventory-interval", type=int, default=600,
                    help="seconds between startup/scheduled-task scans")
    ap.add_argument("--allow-actions", action="store_true",
                    help="let admins terminate processes from the dashboard")
    ap.add_argument("--once", action="store_true", help="send one report and exit")
    args = ap.parse_args()
    if not args.token:
        sys.exit("Agent token missing: pass --token or set SENTINELX_AGENT_TOKEN")

    aid = agent_id()
    session = requests.Session()
    session.headers.update({"Authorization": f"Bearer {args.token}"})
    psutil.cpu_percent(interval=None)  # prime CPU counters
    for p in psutil.process_iter():
        try:
            p.cpu_percent(None)
        except psutil.Error:
            pass

    startup, tasks, last_inventory = [], [], 0.0
    pending_results: list[dict] = []
    print(f"SentinelX agent {AGENT_VERSION} id={aid} -> {args.server}"
          f"{' (actions enabled)' if args.allow_actions else ''}")
    while True:
        t0 = time.time()
        if t0 - last_inventory >= args.inventory_interval:
            startup, tasks, last_inventory = collect_startup(), collect_tasks(), t0
        payload = {
            "agent_id": aid,
            "agent_version": AGENT_VERSION,
            "collected_at": now_iso(),
            "allow_actions": args.allow_actions,
            "host": collect_host(),
            "processes": collect_processes(),
            "connections": collect_connections(),
            "startup": startup,
            "tasks": tasks,
            "action_results": pending_results,
        }
        try:
            r = session.post(f"{args.server.rstrip('/')}/api/ingest", json=payload, timeout=30)
            r.raise_for_status()
            pending_results = []
            body = r.json()
            print(f"[{datetime.now():%H:%M:%S}] sent {len(payload['processes'])} processes, "
                  f"{len(payload['connections'])} connections; new alerts: {body.get('new_alerts', 0)}")
            if args.allow_actions:
                pending_results = [run_action(a) for a in body.get("actions", [])]
        except requests.RequestException as e:
            print(f"[{datetime.now():%H:%M:%S}] send failed: {e}", file=sys.stderr)
        if args.once:
            break
        time.sleep(max(1, args.interval - (time.time() - t0)))


if __name__ == "__main__":
    main()
