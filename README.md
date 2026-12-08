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
| POST | `/api/hosts/{id}/actions` | admin | Queue `kill_process` |

## Next steps

- Per-agent enrolment and token rotation; TLS by default
- Windows Event Log collection (4688 process creation with command line, 4624 logons, PowerShell 4104 script blocks): far better script visibility than polling
- Authenticode signature status of each executable (unsigned + new + rare is a strong signal)
- An Isolation Forest over per-host feature vectors once there is enough history
- Email/Teams notifications for high and critical alerts
- Network isolation action (firewall block-all except the server)
