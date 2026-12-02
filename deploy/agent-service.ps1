#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs (or removes) the Aegis EDR agent as a Windows service running as
  LocalSystem. Auto-starts (delayed) at boot, restarts on crash, no UAC.

.EXAMPLE
  .\agent-service.ps1                        # install + start (default API)
  .\agent-service.ps1 -Api http://10.0.0.5:8081
  .\agent-service.ps1 -Uninstall             # stop + remove (state kept)
#>
param(
  [string]$Api = "http://localhost:8081",
  [switch]$Uninstall,
  [switch]$NoStart
)

$ErrorActionPreference = "Stop"
$exe = Join-Path $PSScriptRoot "..\agent\bin\aegis-agent.exe"
if (-not (Test-Path $exe)) {
  throw "agent binary not found at $exe - build it first: cd ..\agent; go build -o bin\aegis-agent.exe .\cmd\aegis-agent"
}
$exe = (Resolve-Path $exe).Path

if ($Uninstall) {
  & $exe svc uninstall
  Start-Sleep -Seconds 1
  Get-CimInstance Win32_Service -Filter "Name='AegisAgent'" -ErrorAction SilentlyContinue |
    ForEach-Object { Write-Host "still present: $($_.State)" }
  Write-Host "AegisAgent uninstalled (state kept in C:\ProgramData\AegisEDR)."
  exit 0
}

# stop any console-mode dev copies so two agents don't fight over the API
Get-Process aegis-agent -ErrorAction SilentlyContinue | ForEach-Object {
  Write-Host "stopping console agent (pid $($_.Id))"
  Stop-Process -Id $_.Id -Force
}

# install (embeds api/state/logfile into the service binPath; migrates the
# per-user state file so the service keeps the same endpoint identity)
& $exe svc install -api $Api
if ($LASTEXITCODE -ne 0) { throw "svc install failed (exit $LASTEXITCODE)" }

# richer Security-channel events (4688 process creation); idempotent
try { auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null } catch { Write-Host "auditpol skipped: $_" }

if (-not $NoStart) { Start-Service AegisAgent }
Start-Sleep -Seconds 2
Get-CimInstance Win32_Service -Filter "Name='AegisAgent'" |
  Format-List Name, State, StartMode, StartName, ProcessId
Write-Host ""
Write-Host "Log:   C:\ProgramData\AegisEDR\agent.log"
Write-Host "State: C:\ProgramData\AegisEDR\agent-state.json"
Write-Host "Useful: aegis-agent svc status · aegis-agent svc uninstall"
