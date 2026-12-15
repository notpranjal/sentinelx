# SentinelX

Centralised security monitoring for a group of Windows PCs. A small agent on each PC reports
processes, network connections, startup programs and scheduled tasks to a central server.
The server checks every report against detection rules and against what is normal for that PC,
then shows the findings on one admin dashboard: which computer, which Windows user, which process,
and what to do about it.

```
 Windows PC (agent) ──┐
 Windows PC (agent) ──┼──HTTPS/JSON──▶  Server (FastAPI + SQLite)  ──▶  Admin dashboard (browser)
 Windows PC (agent) ──┘                 rules.py  +  anomaly.py
```

## Quick start (one machine)

```powershell
pip install -r server/requirements.txt -r agent/requirements.txt
cd server
python -m uvicorn app:app --host 0.0.0.0 --port 8600
```

On first start the server creates `server/data/config.json` with two random tokens:
`agent_token` (for agents) and `admin_token` (for the dashboard). You can set your own with the
`SENTINELX_AGENT_TOKEN` and `SENTINELX_ADMIN_TOKEN` environment variables instead.

Open http://127.0.0.1:8600 and sign in with the admin token.

On each PC to monitor (an elevated prompt sees every user's processes):

```powershell
python agent/sentinel_agent.py --server http://SERVER-IP:8600 --token <agent_token>
```

To try the detections without real malware, send fake demo PCs to the server:

```powershell
python tools/simulate.py --token <agent_token>
```

## What it detects

**Rules** (`server/rules.py`), known attack patterns:

| Rule | Severity | Example |
|---|---|---|
| `masquerade` | critical | `svchost.exe` running from outside `System32` |
| `offensive-tool` | critical | Mimikatz, LaZagne, netcat, PsExec service |
| `ps-obfuscated` | medium/high | PowerShell with `-enc`, hidden window, download cradles |
| `lolbin` | high | `mshta http://…`, `certutil -urlcache`, `regsvr32 /i:http` |
| `office-child-shell` | high | Word or Excel starting `cmd`/`powershell` (macro) |
| `script-network` | high | PowerShell/WScript with an open internet connection |
| `suspicious-path` | low/medium | Programs running from Temp, Public, Downloads, Recycle Bin |
| `suspicious-port` | medium | Connections to 4444, 1337, 31337, Tor ports |
| `startup-risky` / `task-risky` | medium/high | Startup items or tasks that run scripts or files in Temp |
| `remote-access-tool` | low | AnyDesk, TeamViewer, VNC… (legitimate, but abused by scammers and spyware) |

**Anomaly detection** (`server/anomaly.py`), the unknown:

1. Each PC learns a baseline over its first 10 reports (about 5 minutes): every program path,
   listening port and auto-start entry it normally has. The dashboard shows `LEARNING` meanwhile.
2. After that, anything new is flagged once: a never-seen program, a new open port, a new startup
   item or scheduled task.
3. **Fleet rarity:** a new program that no other monitored PC has ever run is raised to medium.
   A new Windows/Program Files binary that other PCs already run (a normal update) is ignored.
4. **Connection spikes:** the number of outbound internet connections is tracked per PC (running
   mean and variance). More than 4 standard deviations above normal is flagged.

This is statistical behaviour analysis, not a trained machine-learning model. It is explainable
(every alert says why) and needs no training data. See *Next steps* for ML.

## Responding

From an alert, an admin can **acknowledge**, **resolve**, or mark a **false positive** on that PC or
on all PCs (it then never alerts again; suppressions are listed at `/api/suppressions`).

**Terminate process** works only if that PC's agent was started with `--allow-actions`. The agent
collects the command on its next report and refuses it if the process ID now belongs to a
different program or the process was restarted, so a reused ID is never killed by mistake.

## Commands page (`/commands`)

Lists every command run on each PC, with a plain-English line saying what it does.
Dangerous and suspicious ones go into a separate **Needs your attention** section, sorted by danger.
Commands **sent from another computer** are marked in red: PowerShell Remoting, WinRM, PsExec, SSH,
WMI, Remote Desktop, and remote-access tools.

- The page opens on **Remote access & screen sharing**, which lists only commands in three groups:
  - **Screen sharing:** AnyDesk, TeamViewer, Quick Assist, VNC, screen capture.
  - **Remote control & commands:** anything sent from another computer, and Remote Desktop connections.
  - **Ways in opened:** Remote Desktop switched on, PowerShell Remoting or SSH enabled, firewall opened for them, tunnels such as ngrok.

  Screen sharing and newly opened ways in raise an alert on the overview page, as commands from another computer already did.
  **All commands** shows everything.
- **Stop this command** ends a running command and everything it started. It works only while the agent is running on that PC with `--allow-actions`:
  - `tools\start-agent.ps1` starts it in the background. Add `-Admin` so it can also stop programs that run with administrator rights, such as the AnyDesk service.
  - `tools\install-agent.ps1`, run once as Administrator, keeps it running all the time as a scheduled task.
  For a PowerShell command, it stops the PowerShell window or the remote session that ran it.
  It needs `--allow-actions` on that PC.
- **It's safe** and **I've dealt with it** take a command off the list.
  **Always trust it** stops flagging commands started by a program you use on purpose, such as a developer tool.
  Commands from another computer are never trusted automatically.
- The page tells you which sources are on for each PC (**What SentinelX can see**).

Where commands come from:

| Source | Catches | Needs |
|---|---|---|
| Live watch (`--watch-interval`, default 10 ms) | Nearly every program started from a shell or remotely | nothing |
| PowerShell log (event 4104) | Every PowerShell command, including commands typed in a remote session | Script Block Logging on |
| Process log (event 4688) | Every program started, however short | Admin rights and the audit setting |

To turn the logs on, run this once as Administrator on each PC; `-Undo` reverses it:

    powershell -ExecutionPolicy Bypass -File .\tools\enable-command-logging.ps1

Then run the agent as Administrator.

Honest limits:
- Without the process log, commands that finish in a few milliseconds can be missed.
  On a test laptop that wasn't elevated, the live watch caught `cmd`, `whoami` and `ipconfig`, but not every short command.
- `cmd.exe` built-ins (`dir`, `echo`, `set`) start no program, so only their parent `cmd` line is seen.
- Logged commands can contain passwords people typed. Treat the database as sensitive.

New agent flags:
- `--checkin-interval 5`: how often new commands are sent.
- `--watch-interval 0.01`
- `--no-eventlog`
- `--collect-history`: also reads PSReadLine history files.

## Security notes for deployment

- **Use HTTPS.** Tokens travel in the `Authorization` header. Put the server behind a reverse
  proxy with TLS (IIS, Caddy, nginx) or run uvicorn with `--ssl-keyfile/--ssl-certfile`.
- All agents share one token. A stolen agent token can send fake reports but cannot read data.
  Per-agent enrolment tokens are the first thing to add for production.
- The dashboard escapes all endpoint data (command lines are attacker-controlled).
- Keep `server/data/` private: it holds the tokens and the database.
- Tell users their PCs are monitored. In many countries this is a legal requirement.

## Running the agent as a service

Use Task Scheduler ("At startup", "Run whether user is logged on or not", "Run with highest
privileges") with `pythonw.exe C:\SentinelX\agent\sentinel_agent.py --server … --token …`,
or package it with PyInstaller and register it with NSSM.

## API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/api/ingest` | agent | Agent report; returns queued actions |
| GET | `/api/overview` | admin | Counts for the header |
| GET | `/api/hosts`, `/api/hosts/{id}` | admin | Fleet list, latest snapshot of one PC |
| GET | `/api/alerts?status=active&host=&severity=` | admin | Alert list |
| POST | `/api/alerts/{id}/status` | admin | `open`/`acknowledged`/`resolved`/`false_positive` |
| POST | `/api/hosts/{id}/actions` | admin | Queue `kill_process` (`tree: true` also stops what it started) |
| GET | `/api/actions/{id}` | admin | Result of a queued action |
| GET | `/api/commands?host=&verdict=&origin=&q=` | admin | Command list with explanations |
| POST | `/api/commands/{id}/status` | admin | `new`/`safe`/`handled` |
| POST | `/api/commands/{id}/trust` | admin | Trust the program that started it (`scope`: `host`/`fleet`) |
| GET | `/api/trusted-programs` | admin | Trusted programs |

## Next steps

- Per-agent enrolment and token rotation; TLS by default
- Logon events (4624/4625) to show who connected from where
- An ETW-based watcher, so no command is missed even without the audit setting
- Authenticode signature status of each executable (unsigned + new + rare is a strong signal)
- An Isolation Forest over per-host feature vectors once there is enough history
- Email/Teams notifications for high and critical alerts
- Network isolation action (firewall block-all except the server)
