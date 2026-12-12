<#
  SentinelX: turn on Windows' own command logging, so every command is recorded.

  Run ONCE on each monitored computer, in PowerShell opened as Administrator:
      powershell -ExecutionPolicy Bypass -File .\tools\enable-command-logging.ps1

  What it changes (all standard Windows settings, reversible with -Undo):
    1. Audit "Process Creation" (Security log event 4688): Windows logs every program started.
    2. Include the full command line in those events.
    3. PowerShell Script Block Logging (event 4104): every PowerShell command is logged,
       including commands typed in remote PowerShell sessions.
    4. Grows the Security and PowerShell logs to 256 MB so entries aren't overwritten quickly.

  Then run the SentinelX agent as Administrator so it can read the Security log.
  Note: logged commands can contain whatever people type, including passwords.
#>
param([switch]$Undo)

$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Error "Please run this in PowerShell opened as Administrator."; exit 1 }

# "Process Creation" audit subcategory, by GUID so it works on any Windows language.
$processCreation = "{0CCE922B-69AE-11D9-BED3-505054503030}"
$cmdLineKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
$sblKey     = "HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"

if ($Undo) {
    auditpol /set /subcategory:$processCreation /success:disable | Out-Null
    Remove-ItemProperty -Path $cmdLineKey -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $sblKey -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue
    Write-Host "Command logging settings removed."
    exit 0
}

auditpol /set /subcategory:$processCreation /success:enable | Out-Null
New-Item -Path $cmdLineKey -Force | Out-Null
Set-ItemProperty -Path $cmdLineKey -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
New-Item -Path $sblKey -Force | Out-Null
Set-ItemProperty -Path $sblKey -Name EnableScriptBlockLogging -Value 1 -Type DWord
wevtutil sl Security /ms:268435456
wevtutil sl "Microsoft-Windows-PowerShell/Operational" /ms:268435456

Write-Host "Done. Checking:"
auditpol /get /subcategory:$processCreation
Write-Host "Command line in process events: $((Get-ItemProperty $cmdLineKey).ProcessCreationIncludeCmdLine_Enabled)"
Write-Host "PowerShell script block logging: $((Get-ItemProperty $sblKey).EnableScriptBlockLogging)"
Write-Host "Now restart the SentinelX agent as Administrator."
