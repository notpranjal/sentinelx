"""
Command analysis: explain every command in plain English, work out where it
came from (typed here, or sent from another computer), and decide whether it
is normal, suspicious or a threat.

analyse(event, remote_sessions) -> {
    verdict      "threat" | "suspicious" | "normal"
    what         one-sentence plain-English description of what the command does
    reasons      list of plain-English reasons it was flagged (empty when normal)
    origin       {"kind": "local"|"remote"|"document"|"service"|"script"|"typed", "label": "..."}
    score        0-5, used for sorting
}

Each pattern below has a weight:
  0  everyday command, nothing to note
  1  "looking around" (reconnaissance). Normal for IT staff, but it is also what
     an intruder does first. Becomes suspicious when it comes from another computer.
  2  changes security-relevant settings, or downloads things: suspicious
  3  a well-known attack technique: threat
Coming from another computer adds 1. The verdict is threat at 3+, suspicious at 2.
"""
from __future__ import annotations

import re

# (regex, weight, what it does, why it matters [or None])
PATTERNS: list[tuple[re.Pattern, int, str, str | None, str | None]] = []

# Remote-access groups: commands that let someone else see or use this computer.
#   screen   someone can see (and often control) the screen
#   control  commands sent from, or sessions opened to, another computer
#   door     opens a way in for other computers (switching on Remote Desktop, tunnels...)
ACCESS_KINDS = ("control", "screen", "door")


def P(rx: str, weight: int, what: str, why: str | None = None, access: str | None = None) -> None:
    PATTERNS.append((re.compile(rx, re.I), weight, what, why, access))


# --- attack techniques (3) -------------------------------------------------
P(r"-(e|en|enc|enco|encod|encode|encoded|encodedcommand|ec)\s+[a-z0-9+/=]{20,}|frombase64string", 3,
  "Runs instructions that are scrambled (Base64-encoded) so a person can't read them.",
  "Hiding what a command does is a classic malware trick.")
P(r"(downloadstring|downloadfile|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|net\.webclient|curl|wget|start-bitstransfer)"
  r".{0,200}(\|\s*iex|invoke-expression|\biex\b|start-process|\.exe\b|\.ps1\b|\.bat\b|\.vbs\b)", 3,
  "Downloads something from the internet and runs it straight away.",
  "Download-and-run is how most remote attacks install malware.")
P(r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin(\.exe)?\s+delete|"
  r"bcdedit.*recoveryenabled\s+no|delete\s+shadowstorage", 3,
  "Deletes Windows backups and recovery points.",
  "Ransomware does this right before it encrypts your files, so you can't restore them.")
P(r"wevtutil(\.exe)?\s+(cl|clear-log)|clear-eventlog|remove-eventlog", 3,
  "Erases Windows' activity logs.", "Attackers wipe logs to hide what they did.")
P(r"set-mppreference.*-disable|add-mppreference.*-exclusion|sc(\.exe)?\s+(stop|config|delete)\s+windefend|"
  r"disableantispyware|disablerealtimemonitoring", 3,
  "Switches off or blinds Microsoft Defender antivirus.", "Malware turns off antivirus before doing damage.")
P(r"netsh(\.exe)?\s+(advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(mode=)?disable)|"
  r"set-netfirewallprofile.*-enabled\s+(false|0)", 3,
  "Turns off the Windows firewall.", "Removes protection against incoming connections.")
P(r"netsh(\.exe)?.*wlan\s+show\s+profile.*key\s*=\s*clear", 3,
  "Shows saved Wi-Fi passwords in plain text.", "A common way to steal network passwords.")
P(r"netsh(\.exe)?\s+interface\s+portproxy\s+add", 3,
  "Forwards network traffic through this computer to another one.",
  "Attackers use this to reach other computers on your network through this one.", "door")
P(r"reg(\.exe)?\s+save\s+hklm\\(sam|system|security)", 3,
  "Copies the Windows password database to a file.", "Used to crack the passwords of everyone on this PC.")
P(r"comsvcs(\.dll)?.*minidump|procdump.*lsass|sekurlsa|mimikatz|invoke-mimikatz|lsadump", 3,
  "Reads passwords out of Windows' memory.", "This is credential theft.")
P(r"net\s+localgroup\s+administrators\s+\S+\s+/add|add-localgroupmember.*administrators", 3,
  "Gives a user account full administrator control of this computer.",
  "Intruders give themselves admin rights so they can do anything.")
P(r"net1?(\.exe)?\s+user\s+\S+\s+\S*\s*/add|new-localuser", 3,
  "Creates a new user account on this computer.", "A hidden extra account is a common backdoor.")
P(r"new-object\s+(system\.)?net\.sockets\.tcpclient|\bnc(at|64)?(\.exe)?\s+.*-e\s|/dev/tcp/", 3,
  "Opens a raw network connection that lets another computer type commands here (a 'reverse shell').",
  "This hands remote control of the computer to someone else.", "control")
P(r"certutil(\.exe)?.*(-|/)(urlcache|decode)", 3,
  "Uses the certificate tool to download or unpack a file.", "A trusted Windows tool misused to fetch malware.")
P(r"bitsadmin(\.exe)?.*/transfer", 3, "Downloads a file in the background.", "Often used to fetch malware quietly.")
P(r"mshta(\.exe)?\s+.*(http|javascript:|vbscript:)", 3,
  "Runs a script from a web page or inline code using mshta.", "A well-known way to run malware past antivirus.")
P(r"regsvr32(\.exe)?.*/i:\s*http|rundll32(\.exe)?.*javascript:", 3,
  "Runs code from the internet through a built-in Windows program.", "A well-known malware technique.")

# --- risky changes and downloads (2) ---------------------------------------
P(r"reg(\.exe)?\s+add\s+.*\\(currentversion\\run|runonce|winlogon|image file execution options)", 2,
  "Makes a program start automatically when Windows starts.", "Malware does this so it survives a restart.")
P(r"schtasks(\.exe)?\s+/create|register-scheduledtask|new-scheduledtask", 2,
  "Creates a scheduled job that runs a program on a timer.", "A common way for malware to keep coming back.")
P(r"\bsc(\.exe)?\s+(create|config)\b|new-service", 2,
  "Creates or changes a Windows background service.", "Services run with full power and start automatically.")
P(r"netsh(\.exe)?\s+advfirewall\s+firewall\s+add\s+rule|new-netfirewallrule", 2,
  "Opens a door (port) in the Windows firewall.", "Could let other computers connect in.")
P(r"(downloadstring|downloadfile|invoke-webrequest|\biwr\b|invoke-restmethod|net\.webclient|start-bitstransfer|"
  r"\bcurl(\.exe)?\s+\S*https?://|\bwget\b)", 2,
  "Downloads something from the internet.", "Check what was downloaded and from where.")
P(r"invoke-expression|\biex\b", 2, "Runs text as a command.", "Common in scripts that hide what they run.")
P(r"-w(indowstyle)?\s+h(idden)?\b", 2, "Runs without showing a window.", "Hidden windows are typical of malware.")
P(r"invoke-command\s+.*-computername|enter-pssession|new-pssession|\bpsexec(64)?(\.exe)?\s+\\\\|"
  r"\bwinrs(\.exe)?\s+-r|wmic(\.exe)?\s+/node:|invoke-wmimethod.*-computername", 2,
  "Runs a command on a different computer.", "Moving from one computer to the next is how attacks spread.", "control")
P(r"wmic(\.exe)?\s+process\s+call\s+create", 2, "Starts a program through WMI.", "Used to launch programs stealthily.")
P(r"cmdkey(\.exe)?\s+/list|vaultcmd|findstr.*\s/s?i?\s*.*password|select-string.*password", 2,
  "Looks for saved or written-down passwords.", "Searching for passwords is a sign of credential theft.")
P(r"get-clipboard", 2, "Reads whatever is copied to the clipboard.", "Clipboard often holds passwords.")
P(r"attrib(\.exe)?\s+.*\+h.*\+s|attrib(\.exe)?\s+.*\+s.*\+h", 2,
  "Hides files by marking them as system files.", "Malware hides its files this way.")
P(r"icacls(\.exe)?.*/grant\s+everyone|takeown(\.exe)?\s+/f", 2,
  "Changes who is allowed to open or change files.", "Can be used to tamper with protected files.")
P(r"cipher(\.exe)?\s+/w", 2, "Permanently wipes deleted data from the disk.", "Can destroy evidence.")
P(r"-executionpolicy\s+bypass|-ep\s+bypass|-exec\s+bypass", 2,
  "Runs PowerShell with its safety setting switched off.", "Scripts that bypass this setting deserve a look.")
P(r"\b(nc|ncat|nc64)(\.exe)?\b", 2, "Runs netcat, a raw networking tool.", "Netcat is often used for backdoors.")
P(r"taskkill(\.exe)?.*(msmpeng|mssense|defender|avast|avg|norton|mcafee|kaspersky|eset|sophos|sentinel|crowdstrike|csfalcon)", 3,
  "Force-closes security software.", "Malware kills antivirus before acting.")
P(r"msiexec(\.exe)?\s+.*https?://", 2, "Installs software directly from the internet.", "Check where it came from.")

# --- remote access and screen sharing ---------------------------------------
P(r"(ngrok|cloudflared|localtonet|frpc)(\.exe)?\s+\S", 3,
  "Opens a tunnel so someone on the internet can reach this computer.",
  "Tunnels get around the firewall; intruders use them to keep a way back in.", "door")
P(r"\bssh(\.exe)?\s.*\s-R\s*\S", 3, "Opens a reverse SSH tunnel back into this computer.",
  "Lets someone outside reach this computer through the tunnel.", "door")
P(r"\btscon(\.exe)?\s+\d+", 3, "Takes over another user's signed-in Windows session.",
  "Session hijacking: someone gets your screen and everything open on it, without a password.", "control")
P(r"fdenytsconnections.{0,60}(/d\s+0\b|-value\s+0\b|\s0\s*$)", 2,
  "Switches on Remote Desktop, so other computers can sign in and control this one.",
  "Opens this computer to remote sign-ins.", "door")
P(r"(netsh(\.exe)?\s+advfirewall\s+firewall\s+set\s+rule\s+group\s*=\s*\"?remote desktop|"
  r"enable-netfirewallrule.*remote desktop|localport\s*=\s*(3389|5900|5985|5986|22)\b)", 2,
  "Opens the firewall for Remote Desktop, VNC, PowerShell Remoting or SSH.",
  "Lets other computers connect in to control this one.", "door")
P(r"enable-psremoting|\bwinrm(\.cmd)?\s+(quickconfig|qc)\b|set-wsmanquickconfig", 2,
  "Switches on PowerShell Remoting, so other computers can send commands here.",
  "Opens this computer to remote commands.", "door")
P(r"trustedhosts", 2, "Changes which computers may connect with PowerShell Remoting.",
  "Widening this list lets more computers send commands here.", "door")
P(r"openssh\.server|(start|set)-service\s+.*sshd|\bsc(\.exe)?\s+(start|config)\s+sshd|\bnet\s+start\s+sshd", 2,
  "Installs or starts an SSH server, so other computers can connect in.",
  "Opens this computer to remote command-line sign-ins.", "door")
P(r"(net\s+start|start-service|\bsc(\.exe)?\s+(start|config))\s+\"?(termservice|remote desktop services|winrm|remoteregistry|remoteaccess)", 2,
  "Starts a Windows service that lets other computers connect in.",
  "Opens this computer to remote connections.", "door")
P(r"\\terminal services.{0,80}\bshadow\b|\bshadow\b.{0,80}\\terminal services", 2,
  "Changes whether someone can watch your screen through Remote Desktop without asking.",
  "Silent screen watching is a spying technique.", "screen")
P(r"\bmstsc(\.exe)?\b.*/shadow", 2, "Watches (or controls) another user's screen through Remote Desktop.",
  "Someone is viewing a signed-in user's screen.", "screen")
P(r"copyfromscreen|\bgdigrab\b|savescreenshot|screencapture", 2,
  "Takes a picture or recording of the screen.", "Spyware does this to see what you are doing.", "screen")
P(r"\b(anydesk|teamviewer|rustdesk|screenconnect|connectwise|splashtop|radmin|ammyy|supremo|ultraviewer|"
  r"remoteutilities|aeroadmin|getscreen|dwagent|zohoassist|remotepc|logmein|gotoassist|tightvnc|ultravnc|realvnc|"
  r"winvnc|tvnserver|vncserver|vncviewer|chrome_remote_desktop|remoting_host)\w*(\.exe)?\b", 2,
  "Starts a remote-control program that lets someone see and control this screen.",
  "Tech-support scammers ask people to open these. Make sure you know who is connecting.", "screen")
P(r"\bquickassist(\.exe)?\b|\bmsra(\.exe)?\b", 2,
  "Starts Windows Quick Assist / Remote Assistance, which shares this screen with someone else.",
  "Tech-support scammers ask people to open these. Make sure you know who is connecting.", "screen")
P(r"\bmstsc(\.exe)?\b", 0, "Opens Remote Desktop to connect to another computer.", None, "control")

# --- looking around (1) ----------------------------------------------------
P(r"\bwhoami\b", 1, "Shows which user account is running the command, and its permissions.",
  "Usually the very first thing an intruder types.")
P(r"\bnet1?(\.exe)?\s+(user|localgroup|group|accounts)\b", 1, "Lists user accounts or groups on this computer or network.",
  "Intruders list accounts to find one to take over.")
P(r"\bnet1?(\.exe)?\s+(view|share|session)\b|\bnltest\b|\bdsquery\b|get-aduser|get-adcomputer", 1,
  "Lists other computers, shared folders or the company network.", "Mapping the network is a step before spreading.")
P(r"\bnet1?(\.exe)?\s+use\b", 1, "Connects to a shared folder on another computer.")
P(r"\bsysteminfo\b", 1, "Lists details about Windows and the hardware.", "Attackers check this to pick an exploit.")
P(r"\b(quser|query\s+user|qwinsta)\b", 1, "Shows who is signed in to this computer.")
P(r"\btasklist\b|get-process", 1, "Lists the programs that are running.")
P(r"\bnetstat\b|get-nettcpconnection", 1, "Lists the computer's network connections.")
P(r"\barp\s+-a\b|\broute\s+print\b", 1, "Lists other devices on the local network.")
P(r"\bssh(\.exe)?\s|\bscp(\.exe)?\s|\b(s)?ftp(\.exe)?\s", 1, "Connects to, or copies files to/from, another computer.",
  None, "control")
P(r"\btaskkill\b|stop-process", 1, "Force-closes a program.")
P(r"\breg(\.exe)?\s+query\b|get-itemproperty\s+.*hk(lm|cu)", 1, "Reads Windows settings from the registry.")

# --- everyday (0) ----------------------------------------------------------
P(r"\bipconfig\b", 0, "Shows this computer's network settings (IP address, router).")
P(r"\bping(\.exe)?\s", 0, "Checks whether another computer or website can be reached.")
P(r"\bnslookup\b|resolve-dnsname", 0, "Looks up the internet address of a website or server.")
P(r"\btracert\b", 0, "Shows the route network traffic takes to a website.")
P(r"\bhostname(\.exe)?\b", 0, "Shows this computer's name.")
P(r"\bshutdown(\.exe)?\s", 0, "Shuts down or restarts the computer.")
P(r"\b(winget|choco|scoop)\s+(install|upgrade)", 0, "Installs or updates software with a package manager.")
P(r"\bgit(\.exe)?\s", 0, "Runs Git (software version control).")
P(r"\b(npm|npx|pnpm|yarn|pip|python|py|node)(\.exe)?\s", 0, "Runs a developer tool or script.")
P(r"\b(dir|ls|cd|echo|type|cat|copy|cp|move|mv|mkdir|get-childitem|set-location|get-content)\b", 0,
  "Works with files and folders (list, open, copy, move).")

PROGRAM_WHAT = {
    "cmd.exe": "Opens a Command Prompt (Windows' text command window).",
    "powershell.exe": "Starts PowerShell, Windows' scripting command window.",
    "pwsh.exe": "Starts PowerShell 7, a scripting command window.",
    "powershell_ise.exe": "Opens the PowerShell script editor.",
    "wscript.exe": "Runs a Windows script file (.vbs or .js).",
    "cscript.exe": "Runs a Windows script file (.vbs or .js) in a console.",
    "mshta.exe": "Runs an HTML Application (a small web-based program).",
    "bash.exe": "Runs a Linux shell (WSL).", "wsl.exe": "Runs a Linux shell (WSL).",
    "rundll32.exe": "Runs code stored inside a Windows library (DLL).",
    "regsvr32.exe": "Registers a Windows component.",
    "msiexec.exe": "Installs, repairs or removes software.",
    "python.exe": "Runs a Python program.", "node.exe": "Runs a JavaScript (Node.js) program.",
    "PowerShell (typed)": "A command someone typed into PowerShell.",
    "PowerShell command": "A command or script run inside PowerShell.",
    "wsmprovhost.exe": "Hosts a PowerShell session opened from another computer.",
    "winrshost.exe": "Hosts a remote command window opened from another computer.",
    "psexesvc.exe": "PsExec service: lets another computer run programs here.",
    "paexesvc.exe": "PAExec service: lets another computer run programs here.",
}

# How the command arrived, judged from the chain of parent programs.
REMOTE_ORIGIN = {
    "wsmprovhost.exe": "PowerShell Remoting from another computer",
    "winrshost.exe": "Windows Remote Shell from another computer",
    "psexesvc.exe": "PsExec from another computer",
    "paexesvc.exe": "PAExec from another computer",
    "sshd.exe": "an SSH connection from another computer",
}
REMOTE_TOOLS = {
    "anydesk.exe": "AnyDesk", "teamviewer.exe": "TeamViewer", "teamviewer_service.exe": "TeamViewer",
    "rustdesk.exe": "RustDesk", "screenconnect.clientservice.exe": "ScreenConnect",
    "screenconnect.windowsclient.exe": "ScreenConnect", "winvnc.exe": "VNC", "tvnserver.exe": "TightVNC",
    "radmin.exe": "Radmin", "rserver3.exe": "Radmin", "ammyy_admin.exe": "Ammyy Admin",
    "remoteutilities.exe": "Remote Utilities", "atera_agent.exe": "Atera", "splashtop.exe": "Splashtop",
    "srservice.exe": "Splashtop", "chrome_remote_desktop_host.exe": "Chrome Remote Desktop",
    "remoting_host.exe": "Chrome Remote Desktop",
}
DOCUMENT_APPS = {"winword.exe": "Word", "excel.exe": "Excel", "powerpnt.exe": "PowerPoint",
                 "outlook.exe": "Outlook", "onenote.exe": "OneNote", "msaccess.exe": "Access",
                 "acrord32.exe": "Adobe Reader", "acrobat.exe": "Adobe Acrobat"}
SCRIPT_HOSTS = {"wscript.exe", "cscript.exe", "mshta.exe"}


def origin_of(event: dict, remote_sessions: dict[str, str]) -> dict:
    if event.get("source") == "history":
        return {"kind": "typed", "label": f"Typed into PowerShell by {event.get('username') or 'a user'}"}
    chain = [(a.get("name") or "").lower() for a in event.get("ancestry") or []]
    own = (event.get("name") or "").lower()
    if own in REMOTE_ORIGIN:  # the remote session host itself just started
        return {"kind": "remote", "label": f"A session was opened by {REMOTE_ORIGIN[own]}", "via": own}
    for name in chain:
        if name in REMOTE_ORIGIN:
            return {"kind": "remote", "label": f"Sent by {REMOTE_ORIGIN[name]}", "via": name}
        if name in REMOTE_TOOLS:
            return {"kind": "remote", "label": f"Run during a {REMOTE_TOOLS[name]} remote-control session", "via": name}
    if chain and chain[0] == "wmiprvse.exe":
        return {"kind": "remote", "label": "Started through WMI (often from another computer)", "via": "wmiprvse.exe"}
    for name in chain[:3]:
        if name in DOCUMENT_APPS:
            return {"kind": "document", "label": f"Started by a {DOCUMENT_APPS[name]} document", "via": name}
    if chain and chain[0] in SCRIPT_HOSTS:
        return {"kind": "script", "label": f"Started by a script ({chain[0]})", "via": chain[0]}
    user = (event.get("username") or "").split("\\")[-1].lower()
    if user and user in remote_sessions:
        return {"kind": "remote", "label": f"Run in a Remote Desktop session from {remote_sessions[user]}", "via": "rdp"}
    if event.get("source") == "pslog":
        opener = next((n for n in chain[1:] if n and n not in ("cmd.exe", "conhost.exe")), None)
        return {"kind": "local", "label": "Run in PowerShell" + (f", opened by {opener}" if opener else " on this computer")}
    if chain and chain[0] == "services.exe":
        return {"kind": "service", "label": "Started by a Windows service"}
    if "explorer.exe" in chain[:4] or any(n in chain for n in ("windowsterminal.exe", "code.exe")):
        return {"kind": "local", "label": "Run by someone at this computer"}
    if chain:
        return {"kind": "local", "label": f"Started by {(event.get('ancestry') or [{}])[0].get('name')}"}
    return {"kind": "local", "label": "Started on this computer"}


def analyse(event: dict, remote_sessions: dict[str, str] | None = None) -> dict:
    cmd = event.get("cmdline") or event.get("exe") or event.get("name") or ""
    name = (event.get("name") or "").lower()
    hits = [(w, what, why) for rx, w, what, why, _ in PATTERNS if rx.search(cmd)]
    access_hits = {a for rx, _, _, _, a in PATTERNS if a and rx.search(cmd)}
    origin = origin_of(event, remote_sessions or {})

    score = max((h[0] for h in hits), default=0)
    reasons: list[str] = []
    for w, _, why in sorted(hits, key=lambda h: -h[0]):
        if w >= 1 and why and why not in reasons:
            reasons.append(why)

    if origin["kind"] == "remote":
        score += 1
        reasons.insert(0, f"This command came from outside: {origin['label'].lower()}.")
    elif origin["kind"] == "document":
        score = max(score, 3)
        reasons.insert(0, "Documents should never start command windows. This usually means a harmful macro.")
    elif origin["kind"] == "script" and name in ("cmd.exe", "powershell.exe", "pwsh.exe"):
        score = max(score, 2)
        reasons.insert(0, "A script file opened a command window.")

    # Several "looking around" commands in one line (e.g. whoami & net user & ipconfig)
    if sum(1 for h in hits if h[0] == 1) >= 3:
        score = max(score, 2)
        reasons.append("Runs several 'look around' commands in a row, the way an intruder explores a new computer.")

    if hits:
        what = max(hits, key=lambda h: h[0])[1]
        extra = [h[1] for h in hits if h[1] != what and h[0] >= 2]
        if extra:
            what += " Also: " + " ".join(dict.fromkeys(extra))
    else:
        what = PROGRAM_WHAT.get(event.get("name") or "", PROGRAM_WHAT.get(name)) or \
               f"Runs the program {event.get('name') or 'unknown'}."

    verdict = "threat" if score >= 3 else "suspicious" if score >= 2 else "normal"
    if verdict == "normal" and origin["kind"] == "remote":
        verdict = "suspicious"  # any remote command deserves a look, even an innocent one
    # Which remote-access group it belongs to, if any. Someone on another computer
    # running commands here counts first; then screen sharing; then opening a way in.
    if origin["kind"] == "remote":
        access = "control"
    else:
        access = next((k for k in ("screen", "door", "control") if k in access_hits), None)
    return {"verdict": verdict, "what": what, "reasons": reasons, "origin": origin, "score": min(score, 5),
            "access": access}
