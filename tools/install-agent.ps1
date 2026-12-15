<#
  SentinelX: keep the agent running all the time on this computer, with administrator rights,
  so the Stop button works for every program (including AnyDesk/TeamViewer background services).

  Run ONCE, in PowerShell opened as Administrator:
      powershell -ExecutionPolicy Bypass -File .\tools\install-agent.ps1 -Server http://SERVER:8600 -Token <agent token>
  Remove it again:
      powershell -ExecutionPolicy Bypass -File .\tools\install-agent.ps1 -Uninstall

  What it does: saves the token in C:\ProgramData\SentinelX\agent_token.txt (readable only by
  administrators and SYSTEM) and creates a Task Scheduler task "SentinelX Agent" that starts the
  agent at boot as SYSTEM, restarts it if it stops, and allows the Stop button (--allow-actions).
#>
param(
    [string]$Server = "http://127.0.0.1:8600",
    [string]$Token,
    [switch]$NoStop,      # install without allowing the Stop button
    [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Error "Please run this in PowerShell opened as Administrator."; exit 1 }

$taskName  = "SentinelX Agent"
$dataDir   = Join-Path $env:ProgramData "SentinelX"
$tokenFile = Join-Path $dataDir "agent_token.txt"

if ($Uninstall) {
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item $tokenFile -Force -ErrorAction SilentlyContinue
    Write-Host "SentinelX agent task removed."
    exit 0
}

$root  = Split-Path $PSScriptRoot -Parent
$agent = Join-Path $root "agent\sentinel_agent.py"
if (-not $Token) {
    $cfg = Join-Path $root "server\data\config.json"
    if (Test-Path $cfg) { $Token = (Get-Content $cfg -Raw | ConvertFrom-Json).agent_token }
}
if (-not $Token) { Write-Error "No agent token. Pass -Token <agent token from the server's config.json>."; exit 1 }

# Python must be installed for all users (SYSTEM can't use a per-user install in AppData).
$python = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if (-not $python) { $python = (Get-Command python.exe).Source }
if ($python -like "*\AppData\*" -or $python -like "*\WindowsApps\*") {
    Write-Warning "Python is installed only for your user ($python). The task will run as you (with highest rights) instead of SYSTEM, so it starts when you sign in rather than at boot."
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
    $trigger   = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
} else {
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $trigger   = New-ScheduledTaskTrigger -AtStartup
}

# Token file: administrators and SYSTEM only (plus the installing user if the task runs as them).
New-Item -ItemType Directory -Force $dataDir | Out-Null
Set-Content -Path $tokenFile -Value $Token -Encoding ascii -NoNewline
$acl = "icacls `"$tokenFile`" /inheritance:r /grant:r *S-1-5-32-544:F /grant:r *S-1-5-18:F"
if ($principal.UserId -ne "SYSTEM") { $acl += " /grant:r `"$env:USERDOMAIN\$env:USERNAME`":R" }
cmd /c $acl | Out-Null

$argList = "`"$agent`" --server $Server --token-file `"$tokenFile`""
if (-not $NoStop) { $argList += " --allow-actions" }
$action   = New-ScheduledTaskAction -Execute $python -Argument $argList -WorkingDirectory $root
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
              -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
              -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal `
    -Settings $settings -Description "SentinelX security monitoring agent" -Force | Out-Null

# Stop any copy started by hand, then start the task now.
Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" |
    Where-Object { $_.CommandLine -match 'sentinel_agent\.py' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Start-ScheduledTask -TaskName $taskName
Start-Sleep 4
$state = (Get-ScheduledTask -TaskName $taskName).State
Write-Host "Task '$taskName' installed and $state. It reports to $Server$(if (-not $NoStop) {' with the Stop button allowed'})."
