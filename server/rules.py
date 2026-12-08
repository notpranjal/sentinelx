"""
Detection rules. Each rule looks at one agent snapshot and returns findings.

A finding is a dict:
  rule      short id, stable (used for de-duplication and allow-listing)
  severity  low | medium | high | critical
  title     one line for the alert list
  detail    why this was flagged, in plain words
  key       what makes this finding unique on the host (e.g. the exe path)
  process   optional {pid, name, exe, cmdline, username, ppid, create_time}
  action    recommended next step for the administrator
"""
from __future__ import annotations

import re

SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe"}
OFFICE_AND_READERS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
                      "msaccess.exe", "acrord32.exe", "acrobat.exe", "foxitreader.exe"}

# Windows binaries that malware often impersonates, with the only folders they belong in.
PROTECTED_NAMES = {
    "svchost.exe": ("\\windows\\system32\\", "\\windows\\syswow64\\"),
    "lsass.exe": ("\\windows\\system32\\",),
    "csrss.exe": ("\\windows\\system32\\",),
    "winlogon.exe": ("\\windows\\system32\\",),
    "services.exe": ("\\windows\\system32\\",),
    "smss.exe": ("\\windows\\system32\\",),
    "wininit.exe": ("\\windows\\system32\\",),
    "taskhostw.exe": ("\\windows\\system32\\",),
    "spoolsv.exe": ("\\windows\\system32\\",),
    "explorer.exe": ("\\windows\\explorer.exe", "\\windows\\syswow64\\"),
}

# Folders where legitimate installed software rarely runs from.
SUSPICIOUS_DIRS = [
    ("\\appdata\\local\\temp\\", "the user's Temp folder"),
    ("\\windows\\temp\\", "the Windows Temp folder"),
    ("\\users\\public\\", "the Public user folder"),
    ("\\$recycle.bin\\", "the Recycle Bin"),
    ("\\downloads\\", "a Downloads folder"),
    ("\\perflogs\\", "PerfLogs"),
]

KNOWN_OFFENSIVE = {
    "mimikatz.exe": "credential theft tool (Mimikatz)",
    "rubeus.exe": "Kerberos attack tool (Rubeus)",
    "lazagne.exe": "password recovery/stealing tool (LaZagne)",
    "procdump.exe": "memory dump tool, often used to dump lsass credentials",
    "procdump64.exe": "memory dump tool, often used to dump lsass credentials",
    "nc.exe": "netcat, often used for reverse shells",
    "nc64.exe": "netcat, often used for reverse shells",
    "ncat.exe": "ncat, often used for reverse shells",
    "psexesvc.exe": "PsExec service: someone is running commands remotely on this PC",
}
REMOTE_ACCESS = {
    "anydesk.exe": "AnyDesk", "teamviewer.exe": "TeamViewer", "rustdesk.exe": "RustDesk",
    "ammyy_admin.exe": "Ammyy Admin", "winvnc.exe": "VNC server", "tvnserver.exe": "TightVNC server",
    "radmin.exe": "Radmin", "rserver3.exe": "Radmin server", "screenconnect.clientservice.exe": "ScreenConnect",
    "atera_agent.exe": "Atera", "remoteutilities.exe": "Remote Utilities",
}
SUSPICIOUS_PORTS = {4444: "Metasploit default", 1337: "common backdoor port", 31337: "common backdoor port",
                    6666: "IRC/botnet", 6667: "IRC/botnet", 5555: "common RAT port", 9001: "Tor relay",
                    9050: "Tor SOCKS", 9150: "Tor Browser SOCKS"}

PS_ENCODED = re.compile(r"(?:^|\s)-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand|ec)\s+[A-Za-z0-9+/=]{20,}", re.I)
PS_HIDDEN = re.compile(r"-w(?:indowstyle)?\s+h(?:idden)?\b", re.I)
PS_DOWNLOAD = re.compile(r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient|start-bitstransfer|"
                         r"invoke-restmethod|\birm\b", re.I)
PS_EXEC = re.compile(r"invoke-expression|\biex\b|frombase64string|-nop\b|-noprofile|bypass", re.I)


def _lower(s):
    return (s or "").lower()


def _proc(p):
    return {k: p.get(k) for k in ("pid", "ppid", "name", "exe", "cmdline", "username", "create_time")}


def _is_private(ip: str) -> bool:
    if ip.startswith(("10.", "192.168.", "127.", "169.254.", "::1", "fe80", "0.0.0.0")) or ip in ("::", "*"):
        return True
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except (IndexError, ValueError):
            return False
    return False


def evaluate(snapshot: dict) -> list[dict]:
    findings: list[dict] = []
    procs = snapshot.get("processes", [])
    by_pid = {p["pid"]: p for p in procs}

    for p in procs:
        name = _lower(p.get("name"))
        exe = _lower(p.get("exe"))
        cmd = p.get("cmdline") or ""
        parent = by_pid.get(p.get("ppid")) or {}
        pname = _lower(parent.get("name"))

        # 1. Obfuscated / download-and-run PowerShell
        if name in ("powershell.exe", "pwsh.exe") and cmd:
            reasons = []
            if PS_ENCODED.search(cmd):
                reasons.append("runs a Base64-encoded command")
            if PS_HIDDEN.search(cmd):
                reasons.append("hides its window")
            if PS_DOWNLOAD.search(cmd):
                reasons.append("downloads content from the internet")
            if PS_EXEC.search(cmd) and reasons:
                reasons.append("disables safety checks or executes text as code")
            if reasons:
                sev = "high" if len(reasons) >= 2 or "downloads content from the internet" in reasons else "medium"
                findings.append({
                    "rule": "ps-obfuscated", "severity": sev,
                    "title": "Suspicious PowerShell command",
                    "detail": "PowerShell " + ", ".join(reasons) + ". This is how many script-based attacks start.",
                    "key": f"{p['pid']}:{p.get('create_time')}", "process": _proc(p),
                    "action": "Decode and read the command line. If nobody on the IT team ran it, terminate it and check how it was launched (parent process, scheduled tasks, startup items).",
                })

        # 2. Living-off-the-land binaries used to fetch or run code
        lol = None
        lc = cmd.lower()
        if name == "mshta.exe" and ("http" in lc or "javascript:" in lc or "vbscript:" in lc):
            lol = "mshta running remote or inline script"
        elif name == "regsvr32.exe" and "/i:http" in lc.replace(" ", ""):
            lol = "regsvr32 loading a script from the internet (Squiblydoo)"
        elif name == "rundll32.exe" and "javascript:" in lc:
            lol = "rundll32 executing JavaScript"
        elif name == "certutil.exe" and ("-urlcache" in lc or "-decode" in lc or "/urlcache" in lc):
            lol = "certutil used to download or decode a file"
        elif name == "bitsadmin.exe" and "/transfer" in lc:
            lol = "bitsadmin used to download a file"
        elif name in ("wscript.exe", "cscript.exe") and any(d in lc for d in ("\\temp\\", "\\appdata\\", "\\downloads\\", "\\users\\public\\")):
            lol = "Windows Script Host running a script from a user-writable folder"
        if lol:
            findings.append({
                "rule": "lolbin", "severity": "high", "title": "Built-in Windows tool misused",
                "detail": f"{lol}. Attackers use trusted Windows programs like this to avoid antivirus.",
                "key": f"{p['pid']}:{p.get('create_time')}", "process": _proc(p),
                "action": "Check the URL or file in the command line. Terminate the process if it is not a known admin task.",
            })

        # 3. Document / reader spawning a shell (macro or exploit)
        if name in SCRIPT_HOSTS and pname in OFFICE_AND_READERS:
            findings.append({
                "rule": "office-child-shell", "severity": "high",
                "title": f"{parent.get('name')} started {p.get('name')}",
                "detail": "A document application launched a command shell or script host. This usually means a malicious macro or document exploit.",
                "key": f"{p['pid']}:{p.get('create_time')}", "process": _proc(p),
                "action": "Find the document that was open, quarantine it, terminate the shell, and isolate the PC until checked.",
            })

        # 4. Masquerading as a Windows system process
        if name in PROTECTED_NAMES and exe:
            if not any(ok in exe for ok in PROTECTED_NAMES[name]):
                findings.append({
                    "rule": "masquerade", "severity": "critical",
                    "title": f"Fake {p.get('name')} running from the wrong folder",
                    "detail": f"{p.get('name')} is a Windows system process but this copy runs from {p.get('exe')}. Malware often uses system names to hide.",
                    "key": exe, "process": _proc(p),
                    "action": "Treat as compromised: terminate it, collect the file for analysis, and isolate the PC.",
                })

        # 5. Program running from a user-writable / unusual folder
        if exe:
            for frag, label in SUSPICIOUS_DIRS:
                if frag in exe:
                    findings.append({
                        "rule": "suspicious-path", "severity": "low" if frag == "\\downloads\\" else "medium",
                        "title": f"{p.get('name')} running from {label}",
                        "detail": f"Installed software normally runs from Program Files. This program runs from {p.get('exe')}.",
                        "key": exe, "process": _proc(p),
                        "action": "Confirm the user knowingly ran it. If not, terminate it and scan the file.",
                    })
                    break

        # 6. Known offensive tools and remote-access software
        if name in KNOWN_OFFENSIVE:
            findings.append({
                "rule": "offensive-tool", "severity": "critical",
                "title": f"Hacking tool detected: {p.get('name')}",
                "detail": f"{KNOWN_OFFENSIVE[name]} is running.",
                "key": exe or name, "process": _proc(p),
                "action": "Terminate it, reset passwords of users signed in to this PC, and isolate it.",
            })
        elif name in REMOTE_ACCESS:
            findings.append({
                "rule": "remote-access-tool", "severity": "low",
                "title": f"Remote-access software running: {REMOTE_ACCESS[name]}",
                "detail": "Remote-access tools are legitimate but are also abused for spying and scams. Confirm it is approved on this PC.",
                "key": exe or name, "process": _proc(p),
                "action": "If not approved, uninstall it and check who connected recently.",
            })

    # 7. Network: script hosts talking to the internet, and known bad ports
    for c in snapshot.get("connections", []):
        raddr = c.get("raddr")
        if not raddr or c.get("status") not in ("ESTABLISHED", "SYN_SENT"):
            continue
        rip, _, rport = raddr.rpartition(":")
        p = by_pid.get(c.get("pid")) or {}
        name = _lower(p.get("name"))
        if name in SCRIPT_HOSTS - {"cmd.exe"} and not _is_private(rip):
            findings.append({
                "rule": "script-network", "severity": "high",
                "title": f"{p.get('name')} connected to the internet ({raddr})",
                "detail": "A script host has an open connection to an external address. Scripts that phone home are a common sign of malware or spyware.",
                "key": f"{p.get('pid')}:{rip}", "process": _proc(p) if p else None,
                "action": "Look up the address, check the script's command line, and block the address at the firewall if unknown.",
            })
        try:
            port = int(rport)
        except ValueError:
            continue
        if port in SUSPICIOUS_PORTS and not _is_private(rip):
            findings.append({
                "rule": "suspicious-port", "severity": "medium",
                "title": f"Connection to port {port} ({SUSPICIOUS_PORTS[port]})",
                "detail": f"{p.get('name') or 'A process'} connected to {raddr}. This port is commonly used by backdoors and anonymity tools.",
                "key": f"{p.get('exe') or c.get('pid')}:{raddr}", "process": _proc(p) if p else None,
                "action": "Identify the program and confirm the connection is expected.",
            })

    # 8. Persistence: startup items and scheduled tasks pointing at risky places
    risky = ("\\appdata\\local\\temp\\", "\\users\\public\\", "\\windows\\temp\\", "powershell", "mshta",
             "wscript", "cscript", "-enc", "frombase64string", "http://", "https://")
    for s in snapshot.get("startup", []):
        cmd = _lower(s.get("command"))
        hit = next((r for r in risky if r in cmd), None)
        if hit:
            findings.append({
                "rule": "startup-risky", "severity": "high" if hit in ("-enc", "frombase64string", "mshta") else "medium",
                "title": f"Startup entry runs a script or temp file: {s.get('name')}",
                "detail": f"Starts automatically at sign-in via {s.get('source')}: {s.get('command')}",
                "key": f"{s.get('source')}|{s.get('name')}",
                "action": "Remove the entry if nobody recognises it, then find and delete the file it launches.",
            })
    for t in snapshot.get("tasks", []):
        cmd = _lower(f"{t.get('execute')} {t.get('arguments')}")
        hit = next((r for r in risky if r in cmd), None)
        if hit:
            findings.append({
                "rule": "task-risky", "severity": "high" if hit in ("-enc", "frombase64string", "mshta") else "medium",
                "title": f"Scheduled task runs a script: {t.get('name')}",
                "detail": f"Task {t.get('path')}{t.get('name')} runs: {t.get('execute')} {t.get('arguments') or ''}".strip(),
                "key": f"{t.get('path')}{t.get('name')}",
                "action": "Disable the task if it is not from known software, and review its author and trigger.",
            })

    return findings
