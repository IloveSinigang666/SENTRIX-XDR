#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs (or removes) Microsoft Sysmon with the Aegis EDR configuration so
  the agent's "Microsoft-Windows-Sysmon/Operational" collector has telemetry
  to read (process hashes, parent GUIDs, DNS, network, registry...).

.DESCRIPTION
  Idempotent: if Sysmon is already installed the config is refreshed in place;
  otherwise the Sysinternals zip is downloaded to ProgramData (or use a locally
  provided sysmon.exe/Sysmon.zip), then Sysmon is installed with the config.
  Restarts the AegisAgent service afterwards - the agent probes event channels
  once at startup, so it must restart to begin collecting Sysmon.

.EXAMPLE
  .\install-sysmon.ps1                  # download + install with default config
  .\install-sysmon.ps1 -Source C:\path\Sysmon.zip   # offline install
  .\install-sysmon.ps1 -Uninstall
#>
param(
  [string]$Config = "$PSScriptRoot\sysmon-config.xml",
  [string]$Source = "https://download.sysinternals.com/files/Sysmon.zip",
  [string]$ToolsDir = "$env:ProgramData\AegisEDR\Sysmon",
  [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$Channel = "Microsoft-Windows-Sysmon/Operational"

function Get-SysmonService {
  Get-CimInstance Win32_Service -Filter "Name='Sysmon64' OR Name='Sysmon'" |
    Select-Object -First 1
}

function Get-SysmonExe {
  # prefer the installed service's binary (config updates must match it),
  # then a previously downloaded copy, then anything dropped next to this script
  $svc = Get-SysmonService
  if ($svc) {
    $p = $svc.PathName.Trim('"').Split(' ')[0]
    if (Test-Path $p) { return $p }
  }
  foreach ($dir in @($ToolsDir, $PSScriptRoot)) {
    foreach ($name in @("Sysmon64.exe", "Sysmon.exe")) {
      $p = Join-Path $dir $name
      if (Test-Path $p) { return (Resolve-Path $p).Path }
    }
  }
  return $null
}

if ($Uninstall) {
  $svc = Get-SysmonService
  if (-not $svc) { Write-Host "Sysmon is not installed."; exit 0 }
  $exe = Get-SysmonExe
  Write-Host "Stopping and removing Sysmon ($($svc.Name))..."
  if ($exe) { & $exe -u force | Out-Null } else { Stop-Service $svc.Name -Force; & sc.exe delete $svc.Name | Out-Null }
  Start-Sleep -Seconds 2
  Write-Host "Sysmon uninstalled (config kept at $Config)."
  exit 0
}

if (-not (Test-Path $Config)) {
  throw "config not found at $Config"
}
$Config = (Resolve-Path $Config).Path

# 1. locate or download the Sysinternals binaries
$exe = Get-SysmonExe
if (-not $exe) {
  Write-Host "Downloading Sysmon from $Source ..."
  New-Item -ItemType Directory -Force -Path $ToolsDir | Out-Null
  $zip = Join-Path $env:TEMP "Sysmon.zip"
  Invoke-WebRequest -Uri $Source -OutFile $zip -UseBasicParsing
  Expand-Archive -Path $zip -DestinationPath $ToolsDir -Force
  Remove-Item $zip -ErrorAction SilentlyContinue
  $exe = Get-SysmonExe
  if (-not $exe) { throw "Sysmon64.exe not found after extracting $Source to $ToolsDir" }
}
Write-Host "Using Sysmon binary: $exe"

# 2. install fresh (accepts the Sysinternals EULA) or refresh the live config.
#    The config is copied next to the binaries first: some Sysmon builds
#    fail-fast (exit 0xC0000409) when handed paths with spaces, and a local
#    copy keeps re-configuration working even if the app folder moves.
$localConfig = Join-Path (Split-Path $exe) "sysmon-config.xml"
Copy-Item $Config $localConfig -Force
$Config = $localConfig

function Invoke-Sysmon {
  # NOTE: do not name this parameter $Args - that is PowerShell's reserved
  # automatic variable and the splat then passes NOTHING (Sysmon prints
  # usage and exits 87 = invalid parameter).
  param([string[]]$SysArgs, [string]$Step)
  Write-Host "running: $exe $($SysArgs -join ' ')"
  & $exe @SysArgs
  $code = $LASTEXITCODE
  if ($code -ne 0) {
    $hex = "0x{0:X8}" -f ($code -band 0xFFFFFFFF)
    if (($code -band 0xFFFFFFFF) -eq 0xC0000409) {
      throw "STEP $Step FAILED: sysmon exited $hex - fail-fast crash inside Sysmon on this Windows build. Retry after installing the latest Windows updates, or wait for a newer Sysmon release."
    }
    throw "STEP $Step FAILED: sysmon exited $hex ($code) - see its messages above."
  }
}

$svc = Get-SysmonService
if ($svc) {
  Write-Host "Sysmon already installed ($($svc.Name)) - updating config..."
  Invoke-Sysmon -SysArgs @("-c", $Config) -Step "config update"
} else {
  Write-Host "Installing Sysmon service (no config)..."
  try {
    Invoke-Sysmon -SysArgs @("-accepteula", "-i") -Step "service install"
  } catch {
    # Known issue: Sysmon64 15.x fail-fasts (0xC0000409) during install on
    # some very new Windows builds. The 32-bit installer manages the same
    # x64 driver and event channel - fall back to it before giving up.
    if ($exe -notlike "*Sysmon32*" -and (Test-Path (Join-Path (Split-Path $exe) "Sysmon.exe"))) {
      Write-Host "Sysmon64 failed - retrying with the 32-bit installer..."
      $exe = Join-Path (Split-Path $exe) "Sysmon.exe"
      Invoke-Sysmon -SysArgs @("-accepteula", "-i") -Step "service install (32-bit)"
    } else {
      throw
    }
  }
  Write-Host "Applying the EDR config..."
  Invoke-Sysmon -SysArgs @("-c", $Config) -Step "config apply"
}

# 3. verify the service and the event channel the agent reads
Start-Sleep -Seconds 2
$svc = Get-SysmonService
if (-not $svc) { throw "Sysmon service not present after install" }
$svc | Format-List Name, State, StartMode, StartName
$log = Get-WinEvent -ListLog $Channel -ErrorAction SilentlyContinue
if (-not $log) { throw "$Channel not available - Sysmon installed but the event channel is missing" }
Write-Host "$Channel is live ($($log.RecordCount) records so far)."

# 4. the agent probes channels once at startup - bounce whichever EDR
#    services are present so Sysmon telemetry flows immediately
foreach ($svcName in @('aegis-edr', 'AegisAgent')) {
  $agent = Get-CimInstance Win32_Service -Filter "Name='$svcName'"
  if ($agent) {
    Write-Host "Restarting $svcName so it picks up the new channel..."
    Restart-Service $svcName
  }
}
if (-not (Get-CimInstance Win32_Service -Filter "Name='aegis-edr' OR Name='AegisAgent'")) {
  Write-Host "No EDR agent service found - restart your agent (console or service) to start collecting Sysmon."
}

Write-Host ""
Write-Host "Done. EID 1 (process_create) events now carry SHA-256 hashes, parent GUIDs,"
Write-Host "command lines and integrity levels - the Process Explorer inspector and the"
Write-Host "detection engine consume them as they arrive."
