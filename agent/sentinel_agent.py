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
import re
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import psutil
import requests

AGENT_VERSION = "0.2.0"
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


# ------------------------------------------------------- command watcher
#
# The main report runs every 30 s, which misses short commands such as
# `whoami` or `net user` that finish in under a second. This thread checks for
# new processes every second and records every *command*: a shell or admin
# tool, or anything a shell started. For each one it keeps the chain of parent
# programs, which is how the server tells "typed on this PC" from "run from
# another computer" (PowerShell Remoting, PsExec, SSH, WMI, AnyDesk...).

SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
          "bash.exe", "wsl.exe", "powershell_ise.exe"}
COMMAND_PROGRAMS = SHELLS | {
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe", "reg.exe", "net.exe",
    "net1.exe", "netsh.exe", "sc.exe", "wmic.exe", "whoami.exe", "ipconfig.exe", "systeminfo.exe",
    "tasklist.exe", "taskkill.exe", "vssadmin.exe", "wevtutil.exe", "bcdedit.exe", "wbadmin.exe", "curl.exe",
    "ssh.exe", "scp.exe", "ftp.exe", "tftp.exe", "nltest.exe", "quser.exe", "query.exe", "arp.exe",
    "route.exe", "nslookup.exe", "ping.exe", "attrib.exe", "icacls.exe", "takeown.exe", "cipher.exe",
    "msiexec.exe", "cmdkey.exe", "findstr.exe", "psexec.exe", "psexec64.exe", "winrs.exe", "nc.exe",
    "nc64.exe", "ncat.exe", "procdump.exe", "procdump64.exe", "mimikatz.exe", "shutdown.exe", "hostname.exe",
    "tracert.exe", "netstat.exe", "makecab.exe", "expand.exe", "esentutl.exe", "ntdsutil.exe", "dsquery.exe",
    # remote-session hosts: their start means someone opened a session from another computer
    "wsmprovhost.exe", "winrshost.exe", "psexesvc.exe", "paexesvc.exe",
    # screen sharing / remote control / remote access: reported however they were opened
    "mstsc.exe", "msra.exe", "quickassist.exe", "tscon.exe", "shadow.exe",
    "anydesk.exe", "teamviewer.exe", "teamviewer_service.exe", "rustdesk.exe", "ultraviewer_desktop.exe",
    "screenconnect.clientservice.exe", "screenconnect.windowsclient.exe", "splashtop.exe", "srservice.exe",
    "winvnc.exe", "tvnserver.exe", "vncserver.exe", "vncviewer.exe", "radmin.exe", "rserver3.exe",
    "ammyy_admin.exe", "supremo.exe", "aa_v3.exe", "remoteutilities.exe", "rutserv.exe", "dwagent.exe",
    "remoting_host.exe", "chrome_remote_desktop_host.exe", "logmein.exe", "g2ax_comm_expert.exe",
    "ngrok.exe", "cloudflared.exe", "frpc.exe", "localtonet.exe",
}
# Programs that are only interesting when a shell (or remote service) started them.
REMOTE_PARENTS = {"wsmprovhost.exe", "winrshost.exe", "psexesvc.exe", "paexesvc.exe", "sshd.exe", "wmiprvse.exe"}
IGNORE = {"conhost.exe", "openconsole.exe"}


class CommandWatcher:
    def __init__(self, interval: float, own_pid: int):
        import threading
        from collections import deque
        self.interval = interval
        self.own_pid = own_pid
        self.known: dict[int, float] = {}  # pid -> create_time of every process seen
        self.recent: dict[int, dict] = {}  # pid -> name/ancestry/user of commands seen recently
        self.tracked: set[tuple[int, float]] = set()  # commands we reported that are still running
        self.events = deque(maxlen=3000)  # oldest dropped if the server is unreachable for a long time
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self._scan(initial=True)  # report commands already running when the agent starts
        self.thread.start()

    def drain(self) -> list[dict]:
        with self.lock:
            out = list(self.events)
            self.events.clear()
        return out

    def requeue(self, events: list[dict]):
        with self.lock:
            self.events.extendleft(reversed(events))

    def _ancestry(self, p: psutil.Process) -> list[dict]:
        chain = []
        try:
            cur = p.parent()
            while cur is not None and len(chain) < 5:
                try:
                    chain.append({"pid": cur.pid, "name": cur.name()})
                    cur = cur.parent()
                except psutil.Error:
                    break
        except psutil.Error:
            pass
        return chain

    def _scan(self, initial: bool = False):
        # Listing process IDs is a single cheap system call (~0.05 ms); a full
        # process_iter() with details takes seconds on a busy PC. So: list IDs,
        # and only look closely at IDs we have not seen before.
        pids = set(psutil.pids())
        new = pids - self.known.keys()
        for pid in list(self.known):
            if pid not in pids:
                del self.known[pid]
        for pid in new:
            try:
                p = psutil.Process(pid)
                with p.oneshot():
                    name = p.name()
                    ppid = p.ppid()
                    ctime = p.create_time()
            except psutil.Error:
                continue  # already gone, or a protected system process
            # Read the command line immediately: commands like `whoami` live ~12 ms.
            try:
                early_cmd = " ".join(p.cmdline())
            except psutil.Error:
                early_cmd = None
            self.known[pid] = ctime
            lname = name.lower()
            if pid == self.own_pid or lname in IGNORE or not lname:
                continue
            try:
                parent = psutil.Process(ppid).name().lower() if ppid else ""
            except psutil.Error:
                parent = ""
            if lname not in COMMAND_PROGRAMS and parent not in SHELLS and parent not in REMOTE_PARENTS:
                continue
            cmd = early_cmd
            try:
                with p.oneshot():
                    exe = p.exe()
                    user = p.username()
            except psutil.Error:
                exe = user = None  # finished before we could read it; still record that it ran
            if user is None:  # usually the same account as the parent
                try:
                    user = psutil.Process(ppid).username()
                except psutil.Error:
                    pass
            ancestry = self._ancestry(p)
            if any(a["pid"] == self.own_pid for a in ancestry):
                continue  # the agent's own helper commands
            if not ancestry and ppid:
                ancestry = [{"pid": ppid, "name": parent or "unknown"}]
            ev = {"source": "process", "pid": pid, "ppid": ppid, "name": name,
                  "exe": exe, "cmdline": (cmd or "")[:MAX_CMDLINE] or None, "username": user,
                  "create_time": ctime, "ancestry": ancestry, "already_running": initial}
            with self.lock:
                self.events.append(ev)
                self.tracked.add((pid, ctime))
                # Remembered so event-log entries (which only carry a pid) can be linked
                # to the program chain, even after the process has exited.
                self.recent[pid] = {"name": name, "ancestry": ancestry, "username": user, "t": time.time()}
                if len(self.recent) > 5000:
                    for k in sorted(self.recent, key=lambda k: self.recent[k]["t"])[:1000]:
                        del self.recent[k]
        with self.lock:
            self.tracked = {k for k in self.tracked if self.known.get(k[0]) == k[1]}

    def running(self) -> list[list]:
        """[pid, create_time] of reported commands that are still running, so the
        dashboard can show 'still running' vs 'finished' within seconds."""
        with self.lock:
            return [list(k) for k in self.tracked]

    def _run(self):
        while True:
            time.sleep(self.interval)
            try:
                self._scan()
            except Exception as e:  # never let the watcher die
                print(f"command watcher error: {e}", file=sys.stderr)


class EventLogReader:
    """Reads commands that Windows itself recorded. Unlike polling, nothing is missed.

    * PowerShell log, event 4104 (Script Block Logging): every PowerShell command,
      including ones typed inside a remote PowerShell session, which never start a
      separate program. Readable without admin rights when logging is switched on.
    * Security log, event 4688 (process creation with command line): every program
      started, however briefly. Needs admin rights and the audit setting from
      tools/enable-command-logging.ps1.
    Each log is read from where the previous read stopped (record IDs kept on disk).
    """
    NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    PS_LOG = "Microsoft-Windows-PowerShell/Operational"
    # Script blocks PowerShell runs for itself on every prompt / tab-completion: pure noise.
    PS_NOISE = re.compile(r"^\s*(prompt|\{\s*set-strictmode -version 1; \$_\.(psmessagedetails|errorcategory_message|origininfo)\s*\}|"
                          r"\$global:\?|exit \$lastexitcode|\{ \$_\.\w+ \})\s*$", re.I)

    def __init__(self, watcher: "CommandWatcher"):
        self.watcher = watcher
        self.state_file = STATE_DIR / "eventlog_state.json"
        try:
            self.state = json.loads(self.state_file.read_text())
        except (OSError, json.JSONDecodeError):
            self.state = {}
        self.status: dict[str, str] = {}

    def _query(self, log: str, xpath: str, count: int, newest_first: bool = False) -> list:
        import xml.etree.ElementTree as ET
        try:
            r = subprocess.run(["wevtutil", "qe", log, f"/q:{xpath}", "/f:xml", f"/c:{count}",
                                f"/rd:{'true' if newest_first else 'false'}"],
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (OSError, subprocess.SubprocessError) as e:
            self.status[log] = f"unavailable: {e}"
            return []
        if r.returncode != 0:
            self.status[log] = "not readable (" + (r.stderr.strip().splitlines() or ["error"])[0][:120] + ")"
            return []
        self.status[log] = "ok"
        if not r.stdout.strip():
            return []
        try:
            return list(ET.fromstring(f"<Events>{r.stdout}</Events>"))
        except ET.ParseError:
            return []

    def _fields(self, ev) -> tuple[dict, dict]:
        sys_ = ev.find(self.NS + "System")
        meta = {
            "record": int(sys_.findtext(self.NS + "EventRecordID") or 0),
            "time": (sys_.find(self.NS + "TimeCreated").get("SystemTime") if sys_.find(self.NS + "TimeCreated") is not None else None),
            "pid": int((sys_.find(self.NS + "Execution").get("ProcessID") or 0)) if sys_.find(self.NS + "Execution") is not None else 0,
            "sid": sys_.find(self.NS + "Security").get("UserID") if sys_.find(self.NS + "Security") is not None else None,
        }
        data = {d.get("Name"): (d.text or "") for d in ev.iter(self.NS + "Data")}
        return meta, data

    def _new_records(self, log: str, event_id: int, first_take: int = 40) -> list:
        last = self.state.get(log)
        if last is None:
            # First run: start just before the newest matching events, so a scan shows recent history.
            newest = self._query(log, f"*[System[(EventID={event_id})]]", first_take, newest_first=True)
            events = list(reversed(newest))
        else:
            events = self._query(log, f"*[System[(EventID={event_id}) and (EventRecordID>{last})]]", 300)
        if events:
            self.state[log] = max(self._fields(e)[0]["record"] for e in events)
        elif last is None and self.status.get(log) == "ok":
            self.state[log] = 0
        return events

    @staticmethod
    def _iso_to_epoch(t: Optional[str]) -> Optional[float]:
        if not t:
            return None
        try:
            return datetime.fromisoformat(t.replace("Z", "+00:00")[:26] + ("+00:00" if t.endswith("Z") else "")).timestamp()
        except ValueError:
            return None

    def collect(self) -> list[dict]:
        out: list[dict] = []
        # --- PowerShell script blocks
        for ev in self._new_records(self.PS_LOG, 4104):
            meta, d = self._fields(ev)
            text = (d.get("ScriptBlockText") or "").strip()
            path = d.get("Path") or ""
            # Script files and modules (Path set) are mostly PowerShell's own code; keep typed/inline
            # commands, plus script files running from places malware uses.
            if not text or self.PS_NOISE.match(text):
                continue
            if text.startswith("{") and text.endswith("}"):
                continue  # a { ... } block nested in a larger script; the outer script is logged on its own
            if path and not re.search(r"\\(temp|downloads|users\\public|appdata\\local\\temp)\\", path, re.I):
                continue
            if d.get("MessageNumber") not in (None, "", "1"):
                continue  # long blocks are split into parts; the first part says enough
            host = self.watcher.recent.get(meta["pid"]) or {}
            if not host:
                try:
                    p = psutil.Process(meta["pid"])
                    host = {"name": p.name(), "ancestry": self.watcher._ancestry(p), "username": p.username()}
                except psutil.Error:
                    host = {"name": "powershell.exe"}
            ancestry = [{"pid": meta["pid"], "name": host.get("name") or "powershell.exe"}] + list(host.get("ancestry") or [])
            if any(a.get("pid") == self.watcher.own_pid for a in ancestry):
                continue
            out.append({"source": "pslog", "record": meta["record"], "pid": None, "name": "PowerShell command",
                        "cmdline": text[:4000], "username": host.get("username") or meta["sid"],
                        "create_time": self._iso_to_epoch(meta["time"]), "ancestry": ancestry,
                        "script_path": path or None})
        # --- Security 4688 (only if the audit setting is on and we are elevated)
        if is_elevated():
            recent = {pid: v["name"].lower() for pid, v in self.watcher.recent.items()}
            for ev in self._new_records("Security", 4688):
                meta, d = self._fields(ev)
                try:
                    npid = int(d.get("NewProcessId") or "0", 16)
                except ValueError:
                    npid = 0
                exe = d.get("NewProcessName") or ""
                name = exe.rsplit("\\", 1)[-1]
                pname = (d.get("ParentProcessName") or "").rsplit("\\", 1)[-1]
                if name.lower() in IGNORE or recent.get(npid) == name.lower():
                    continue  # already caught by the live watcher
                if name.lower() not in COMMAND_PROGRAMS and pname.lower() not in SHELLS and pname.lower() not in REMOTE_PARENTS:
                    continue
                try:
                    if int(d.get("ProcessId") or "0", 16) == self.watcher.own_pid:
                        continue  # started by this agent
                except ValueError:
                    pass
                out.append({"source": "process", "pid": npid, "name": name, "exe": exe,
                            "cmdline": (d.get("CommandLine") or exe)[:MAX_CMDLINE],
                            "username": f"{d.get('SubjectDomainName')}\\{d.get('SubjectUserName')}",
                            "create_time": self._iso_to_epoch(meta["time"]),
                            "ancestry": [{"pid": None, "name": pname}] if pname else [], "from_eventlog": True})
        try:
            self.state_file.write_text(json.dumps(self.state))
        except OSError:
            pass
        return out


def collect_ps_history(offsets: dict, first_lines: int = 100) -> list[dict]:
    """New lines typed into PowerShell (PSReadLine history), for every profile this agent can read.
    Opt-in (--collect-history): people sometimes type passwords into commands."""
    out = []
    users_dir = Path(os.environ.get("SYSTEMDRIVE", "C:") + "\\Users")
    rel = Path("AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt")
    for profile in users_dir.iterdir() if users_dir.is_dir() else []:
        f = profile / rel
        try:
            size = f.stat().st_size
        except OSError:
            continue
        key = str(f)
        start = offsets.get(key)
        try:
            with open(f, "rb") as fh:
                if start is None:  # first time: only the most recent lines
                    lines = fh.read().decode("utf-8", "replace").splitlines()[-first_lines:]
                else:
                    if size < start:  # history file was trimmed/rewritten
                        start = 0
                    fh.seek(start)
                    lines = fh.read().decode("utf-8", "replace").splitlines()
                offsets[key] = size
        except OSError:
            continue
        for line in lines:
            if line.strip():
                out.append({"source": "history", "username": profile.name, "cmdline": line[:MAX_CMDLINE],
                            "name": "PowerShell (typed)"})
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
            # "tree": also stop everything this command started (a remote shell's children),
            # children first so they cannot be re-parented and keep running.
            victims = (p.children(recursive=True) if action.get("tree") else []) + [p]
            for v in victims:
                try:
                    v.terminate()
                except psutil.NoSuchProcess:
                    pass
            gone, alive = psutil.wait_procs(victims, timeout=5)
            for v in alive:
                try:
                    v.kill()
                except psutil.NoSuchProcess:
                    pass
            extra = f" and {len(victims) - 1} program(s) it started" if len(victims) > 1 else ""
            result.update(ok=True, message=f"stopped{extra}")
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
    ap.add_argument("--token-file", help="read the agent token from this file (keeps it out of the task list)")
    ap.add_argument("--interval", type=int, default=30, help="seconds between reports")
    ap.add_argument("--inventory-interval", type=int, default=600,
                    help="seconds between startup/scheduled-task scans")
    ap.add_argument("--allow-actions", action="store_true",
                    help="let admins terminate processes from the dashboard")
    ap.add_argument("--once", action="store_true", help="send one report and exit")
    ap.add_argument("--watch-interval", type=float, default=0.01,
                    help="seconds between checks for new commands (lower catches shorter commands)")
    ap.add_argument("--checkin-interval", type=int, default=5,
                    help="seconds between quick check-ins (new commands, stop requests)")
    ap.add_argument("--no-eventlog", action="store_true",
                    help="don't read commands from the Windows event logs (PowerShell 4104, Security 4688)")
    ap.add_argument("--collect-history", action="store_true",
                    help="also send what users typed into PowerShell (may contain typed passwords)")
    args = ap.parse_args()
    if not args.token and args.token_file:
        try:
            args.token = Path(args.token_file).read_text(encoding="utf-8").strip()
        except OSError as e:
            sys.exit(f"Can't read the token file: {e}")
    if not args.token:
        sys.exit("Agent token missing: pass --token, --token-file or set SENTINELX_AGENT_TOKEN")

    aid = agent_id()
    session = requests.Session()
    session.headers.update({"Authorization": f"Bearer {args.token}"})
    psutil.cpu_percent(interval=None)  # prime CPU counters
    for p in psutil.process_iter():
        try:
            p.cpu_percent(None)
        except psutil.Error:
            pass

    startup, tasks, last_inventory, last_full = [], [], 0.0, 0.0
    pending_results: list[dict] = []
    watcher = CommandWatcher(args.watch_interval, os.getpid())
    watcher.start()
    eventlog = None if args.no_eventlog or not IS_WINDOWS else EventLogReader(watcher)
    hist_file = STATE_DIR / "history_offsets.json"
    try:
        hist_offsets = json.loads(hist_file.read_text()) if hist_file.exists() else {}
    except (OSError, json.JSONDecodeError):
        hist_offsets = {}
    print(f"SentinelX agent {AGENT_VERSION} id={aid} -> {args.server}"
          f"{' (actions enabled)' if args.allow_actions else ''}"
          f"{' (PowerShell history on)' if args.collect_history else ''}")
    while True:
        t0 = time.time()
        full = args.once or t0 - last_full >= args.interval
        if args.once:
            time.sleep(2.0)  # let the watcher catch a scan
        commands = watcher.drain()
        if eventlog:
            try:
                commands += eventlog.collect()
            except Exception as e:  # a log problem must never stop reporting
                print(f"event log read failed: {e}", file=sys.stderr)
        if args.collect_history:
            commands += collect_ps_history(hist_offsets)
        payload = {
            "agent_id": aid,
            "agent_version": AGENT_VERSION,
            "collected_at": now_iso(),
            "allow_actions": args.allow_actions,
            "commands": commands,
            "running_commands": watcher.running(),
            "action_results": pending_results,
        }
        if full:
            if t0 - last_inventory >= args.inventory_interval:
                startup, tasks, last_inventory = collect_startup(), collect_tasks(), t0
            payload["capture"] = {
                "live_watch_ms": round(args.watch_interval * 1000),
                "powershell_log": (eventlog.status.get(EventLogReader.PS_LOG) if eventlog else "off") or "not read yet",
                "process_log": ("off" if not eventlog else "needs admin" if not is_elevated()
                                else eventlog.status.get("Security") or "not read yet"),
                "history": bool(args.collect_history),
            }
            payload.update(host=collect_host(), processes=collect_processes(),
                           connections=collect_connections(), startup=startup, tasks=tasks)
        else:
            payload["light"] = True  # quick check-in: commands + stop requests only
        try:
            r = session.post(f"{args.server.rstrip('/')}/api/ingest", json=payload, timeout=30)
            r.raise_for_status()
            pending_results = []
            if full:
                last_full = t0
            if args.collect_history:
                try:
                    hist_file.write_text(json.dumps(hist_offsets))
                except OSError:
                    pass
            body = r.json()
            if full or commands or body.get("actions"):
                print(f"[{datetime.now():%H:%M:%S}] {'report' if full else 'check-in'}: "
                      f"{len(commands)} new command(s); new alerts: {body.get('new_alerts', 0)}")
            if args.allow_actions:
                pending_results = [run_action(a) for a in body.get("actions", [])]
                if pending_results:
                    continue  # report the result straight away
        except requests.RequestException as e:
            watcher.requeue(commands)
            print(f"[{datetime.now():%H:%M:%S}] send failed: {e}", file=sys.stderr)
        if args.once:
            break
        time.sleep(max(0.5, args.checkin_interval - (time.time() - t0)))


if __name__ == "__main__":
    main()
