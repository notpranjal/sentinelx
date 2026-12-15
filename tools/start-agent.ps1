<#
  SentinelX: start the agent on this computer in the background, with the Stop button allowed.

      powershell -ExecutionPolicy Bypass -File .\tools\start-agent.ps1            # as you
      powershell -ExecutionPolicy Bypass -File .\tools\start-agent.ps1 -Admin     # as administrator
      powershell -ExecutionPolicy Bypass -File .\tools\start-agent.ps1 -Stop      # stop it

  Without -Admin it can stop programs you started, but not programs that run with
  administrator rights (for example the AnyDesk or TeamViewer background service).
  -Admin shows the Windows "Do you want to allow..." prompt.
  It stops when you sign out. To keep it running all the time, use install-agent.ps1.
#>
param(
    [string]$Server = "http://127.0.0.1:8600",
    [string]$Token,
    [switch]$Admin,
    [switch]$Stop
)
$ErrorActionPreference = "Stop"
$root  = Split-Path $PSScriptRoot -Parent
$agent = Join-Path $root "agent\sentinel_agent.py"

function Get-RunningAgent {
    Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" |
        Where-Object { $_.CommandLine -match 'sentinel_agent\.py' }
}

if ($Stop) {
    $running = @(Get-RunningAgent)
    if (-not $running) { Write-Host "The agent isn't running."; exit 0 }
    $running | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    Write-Host "Stopped $($running.Count) agent process(es)."
    exit 0
}

$running = @(Get-RunningAgent)
if ($running) {
    Write-Host "The agent is already running (process $($running[0].ProcessId)). Use -Stop first to restart it."
    exit 0
}

# Token: given, or read from the server's config when the server runs on this computer.
if (-not $Token) {
    $cfg = Join-Path $root "server\data\config.json"
    if (Test-Path $cfg) { $Token = (Get-Content $cfg -Raw | ConvertFrom-Json).agent_token }
}
if (-not $Token) { Write-Error "No agent token. Pass -Token <agent token from the server's config.json>."; exit 1 }

# Hand the token over in a file only this user can read, not on the command line.
$tokenFile = Join-Path $env:LOCALAPPDATA "SentinelX\agent_token.txt"
New-Item -ItemType Directory -Force (Split-Path $tokenFile) | Out-Null
Set-Content -Path $tokenFile -Value $Token -Encoding ascii -NoNewline

$python = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if (-not $python) { $python = (Get-Command python.exe).Source }
$agentArgs = @("`"$agent`"", "--server", $Server, "--token-file", "`"$tokenFile`"", "--allow-actions")

if ($Admin) {
    Start-Process $python -ArgumentList $agentArgs -Verb RunAs -WindowStyle Hidden
} else {
    Start-Process $python -ArgumentList $agentArgs -WindowStyle Hidden
}
Start-Sleep 3
$now = @(Get-RunningAgent)
if ($now) { Write-Host "Agent started (process $($now[0].ProcessId))$(if ($Admin) {' as administrator'}). It reports to $Server." }
elseif ($Admin) { Write-Host "Agent started as administrator (Windows hides its details from this non-admin window). It reports to $Server." }
else      { Write-Error "The agent didn't start. Run it directly to see why: python `"$agent`" --server $Server --token-file `"$tokenFile`" --once" }
