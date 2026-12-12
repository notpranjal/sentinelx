"""
Send synthetic snapshots from fake DEMO computers so you can test detections
and the dashboard without real malware. Nothing runs on your PC: it only posts
JSON describing made-up processes to the server.

  python tools/simulate.py --token <agent token> [--server http://127.0.0.1:8600]

It warms each fake host past the learning period with normal activity, then
injects suspicious behaviour into two of them.
"""
import argparse
import time
import uuid

import requests

BASE_PROCS = [
    ("System", None, None, "NT AUTHORITY\\SYSTEM", 0),
    ("lsass.exe", r"C:\Windows\System32\lsass.exe", r"C:\Windows\System32\lsass.exe", "NT AUTHORITY\\SYSTEM", 600),
    ("svchost.exe", r"C:\Windows\System32\svchost.exe", r"C:\Windows\System32\svchost.exe -k netsvcs", "NT AUTHORITY\\SYSTEM", 600),
    ("explorer.exe", r"C:\Windows\explorer.exe", r"C:\Windows\explorer.exe", "{u}", 1),
    ("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"chrome.exe", "{u}", 4),
    ("WINWORD.EXE", r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", "WINWORD.EXE /n invoice.docm", "{u}", 4),
]


def snapshot(aid, host, user, extra_procs=(), extra_conns=(), startup=()):
    procs, pid = [], 100
    for name, exe, cmd, owner, ppid in BASE_PROCS:
        pid += 4
        procs.append({"pid": pid, "ppid": ppid, "name": name, "exe": exe, "cmdline": cmd,
                      "username": owner.format(u=f"{host}\\{user}"), "create_time": 1700000000.0 + pid,
                      "cpu": 0.5, "mem_mb": 50.0})
    procs += list(extra_procs)
    conns = [{"pid": 120, "proto": "tcp", "laddr": "192.168.1.20:52000", "raddr": "142.250.1.1:443", "status": "ESTABLISHED"},
             {"pid": 112, "proto": "tcp", "laddr": "0.0.0.0:135", "raddr": None, "status": "LISTEN"}] + list(extra_conns)
    return {"agent_id": aid, "agent_version": "demo", "collected_at": "", "allow_actions": False,
            "host": {"hostname": host, "os": "Windows 11 (DEMO)", "ip": "192.168.1." + str(hash(host) % 200 + 20),
                     "users": [{"name": user}], "elevated": True},
            "processes": procs, "connections": conns, "startup": list(startup), "tasks": [], "action_results": []}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://127.0.0.1:8600")
    ap.add_argument("--token", required=True)
    a = ap.parse_args()
    s = requests.Session()
    s.headers["Authorization"] = f"Bearer {a.token}"
    hosts = [(str(uuid.uuid5(uuid.NAMESPACE_DNS, h)), h, u) for h, u in
             [("DEMO-FINANCE-01", "priya"), ("DEMO-HR-02", "arjun"), ("DEMO-RECEPTION", "kiosk")]]

    def send(snap):
        r = s.post(f"{a.server}/api/ingest", json=snap, timeout=10)
        r.raise_for_status()
        return r.json()["new_alerts"]

    for _ in range(11):  # get past the learning period
        for aid, h, u in hosts:
            send(snapshot(aid, h, u))

    aid, h, u = hosts[0]
    word_pid = 124
    bad = [
        {"pid": 4100, "ppid": word_pid, "name": "powershell.exe", "exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         "cmdline": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
         "username": f"{h}\\{u}", "create_time": 1700001000.0, "cpu": 3.1, "mem_mb": 80.0},
        {"pid": 4200, "ppid": 4100, "name": "svchost.exe", "exe": rf"C:\Users\{u}\AppData\Local\Temp\svchost.exe",
         "cmdline": rf"C:\Users\{u}\AppData\Local\Temp\svchost.exe", "username": f"{h}\\{u}",
         "create_time": 1700001010.0, "cpu": 1.0, "mem_mb": 12.0},
    ]
    conns = [{"pid": 4100, "proto": "tcp", "laddr": "192.168.1.20:53001", "raddr": "203.0.113.66:4444", "status": "ESTABLISHED"},
             {"pid": 4200, "proto": "tcp", "laddr": "0.0.0.0:8899", "raddr": None, "status": "LISTEN"}]
    startup = [{"source": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "name": "WindowsUpdater",
                "command": rf"C:\Users\{u}\AppData\Local\Temp\svchost.exe --silent"}]
    print(h, "new alerts:", send(snapshot(aid, h, u, bad, conns, startup)))

    aid, h, u = hosts[2]
    rat = [{"pid": 5100, "ppid": 104, "name": "AnyDesk.exe", "exe": r"C:\Users\kiosk\Downloads\AnyDesk.exe",
            "cmdline": r"C:\Users\kiosk\Downloads\AnyDesk.exe --service", "username": f"{h}\\{u}",
            "create_time": 1700002000.0, "cpu": 0.4, "mem_mb": 30.0}]
    print(h, "new alerts:", send(snapshot(aid, h, u, rat)))

    # Commands: everyday ones on HR, and an intruder using PowerShell Remoting on FINANCE.
    def cmd(pid, name, line, user, chain, t):
        return {"source": "process", "pid": pid, "ppid": chain[0]["pid"], "name": name, "exe": None,
                "cmdline": line, "username": user, "create_time": 1700003000.0 + t, "ancestry": chain}
    aid, h, u = hosts[1]
    me = [{"pid": 900, "name": "cmd.exe"}, {"pid": 104, "name": "explorer.exe"}]
    everyday = [cmd(6001, "ipconfig.exe", "ipconfig /all", f"{h}\\{u}", me, 1),
                cmd(6002, "ping.exe", "ping intranet.local", f"{h}\\{u}", me, 2),
                cmd(6003, "git.exe", "git pull", f"{h}\\{u}", me, 3)]
    print(h, "commands, new alerts:", s.post(f"{a.server}/api/ingest", json={
        "agent_id": aid, "light": True, "commands": everyday, "running_commands": []}, timeout=10).json()["new_alerts"])

    aid, h, u = hosts[0]
    winrm = [{"pid": 7000, "name": "powershell.exe"}, {"pid": 6990, "name": "wsmprovhost.exe"}, {"pid": 600, "name": "svchost.exe"}]
    intruder = [cmd(7001, "whoami.exe", "whoami /all", f"{h}\\{u}", winrm, 10),
                cmd(7002, "net.exe", "net user support Passw0rd! /add", f"{h}\\{u}", winrm, 11),
                cmd(7003, "net.exe", "net localgroup administrators support /add", f"{h}\\{u}", winrm, 12),
                cmd(7004, "vssadmin.exe", "vssadmin delete shadows /all /quiet", f"{h}\\{u}", winrm, 13),
                cmd(7000, "powershell.exe", "powershell.exe -NoProfile -NonInteractive", f"{h}\\{u}",
                    [{"pid": 6990, "name": "wsmprovhost.exe"}, {"pid": 600, "name": "svchost.exe"}], 9)]
    print(h, "commands, new alerts:", s.post(f"{a.server}/api/ingest", json={
        "agent_id": aid, "light": True, "commands": intruder,
        "running_commands": [[7000, 1700003009.0]]}, timeout=10).json()["new_alerts"])

    # A tech-support scam on RECEPTION: Quick Assist opened, then Remote Desktop switched on
    # and opened in the firewall so the "support agent" can come back later.
    aid, h, u = hosts[2]
    desk = [{"pid": 104, "name": "explorer.exe"}]
    shell = [{"pid": 8100, "name": "cmd.exe"}, {"pid": 104, "name": "explorer.exe"}]
    scam = [cmd(8001, "quickassist.exe", r"C:\Windows\System32\quickassist.exe", f"{h}\\{u}", desk, 20),
            cmd(8002, "reg.exe", r'reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" '
                r"/v fDenyTSConnections /t REG_DWORD /d 0 /f", f"{h}\\{u}", shell, 21),
            cmd(8003, "netsh.exe", 'netsh advfirewall firewall set rule group="remote desktop" new enable=Yes',
                f"{h}\\{u}", shell, 22)]
    print(h, "screen-sharing commands, new alerts:", s.post(f"{a.server}/api/ingest", json={
        "agent_id": aid, "light": True, "commands": scam,
        "running_commands": [[8001, 1700003020.0]]}, timeout=10).json()["new_alerts"])


if __name__ == "__main__":
    main()
