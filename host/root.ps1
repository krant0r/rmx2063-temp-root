# root.ps1 - realme 6 Pro (RMX2063, C.23) temporary root automation.
#
# Full auto cycle: reboot -> weapon race -> verify -> retry.
# The underlying kernel exploit succeeds on roughly 4 of 5 boots; the two
# failure modes (kernel panic with auto-reboot, or a killed payload with the
# device still alive) are both detected and retried automatically, so the
# effective success rate within a few cycles is ~100%.
#
# Usage:
#   .\root.ps1                 # full cycle from scratch (REBOOTS the PHONE!)
#   .\root.ps1 -CheckOnly      # just check whether root is alive
#   .\root.ps1 -MaxAttempts 3
#   .\root.ps1 -Adb C:\platform-tools\adb.exe
#
# Requirements: Windows PowerShell 5.1+, adb (Android platform-tools),
# USB debugging enabled and authorized on the phone.
#
# USB note: after a reboot the phone may come up in charging/PTP USB mode and
# adb will not attach. If that happens, switch USB mode on the phone to
# "File transfer" once - this tool notices, prints a reminder and waits
# up to 5 extra minutes.

param(
  [int]$MaxAttempts = 5,
  [switch]$CheckOnly,
  [string]$Adb = "adb"
)

$ErrorActionPreference = "Continue"
$Root = Split-Path $PSScriptRoot -Parent
$BinDir = Join-Path $Root "bin"
$SuCmd = "/data/local/tmp/su"
$Weapon = "/data/local/tmp/ghost_s28"

function AdbShell([string]$cmd) {
  & $Adb shell $cmd 2>&1 | Out-String
}

function Test-RootAlive {
  $r = AdbShell "$SuCmd -c id"
  return ($r -match "uid=0")
}

# sanity: adb available?
$adbVersion = (& $Adb version 2>&1 | Out-String)
if (-not $adbVersion) { Write-Host "[-] adb not found. Install Android platform-tools and retry, or pass -Adb <path>"; exit 1 }

# push device files (idempotent)
& $Adb push (Join-Path $BinDir "ghost_s28") $Weapon | Out-Null
& $Adb push (Join-Path $BinDir "su") $SuCmd | Out-Null
& $Adb push (Join-Path $BinDir "launch.sh") /data/local/tmp/launch.sh | Out-Null
AdbShell "chmod 755 $Weapon $SuCmd /data/local/tmp/launch.sh" | Out-Null

if ($CheckOnly) {
  if (Test-RootAlive) {
    $idline = AdbShell "$SuCmd -c id"
    Write-Host "[+] root alive: $idline" -ForegroundColor Green
    exit 0
  } else {
    Write-Host "[-] root not alive (expected after a reboot - run the full cycle)"
    exit 1
  }
}

Write-Host "[i] This tool REBOOTS the phone and races the kernel exploit."
Write-Host "[i] One exploit attempt is possible per boot; each cycle takes about 8-10 minutes."

for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
  Write-Host "=== attempt $attempt / $MaxAttempts ===" -ForegroundColor Cyan

  # 1. fresh boot (one race per boot!)
  Write-Host "[.] adb reboot... (if adb disappears after reboot, switch USB to File Transfer on the phone)"
  & $Adb reboot 2>&1 | Out-Null
  & $Adb wait-for-device 2>&1 | Out-Null
  Write-Host "[.] waiting for boot_completed (up to 4 min)..."
  $deadline = (Get-Date).AddMinutes(4)
  $booted = $false
  while ((Get-Date) -lt $deadline) {
    $bc = (AdbShell "getprop sys.boot_completed").Trim()
    if ($bc -eq "1") { $booted = $true; break }
    Start-Sleep -Seconds 5
  }
  if (-not $booted) {
    Write-Host "[-] no boot_completed in 4 min - probably rebooted without adb (USB mode)."
    Write-Host "    >>> ACTION NEEDED: on the phone switch USB mode to File Transfer (MTP)."
    Write-Host "    >>> Waiting up to 5 more minutes..."
    $deadline = (Get-Date).AddMinutes(5)
    while ((Get-Date) -lt $deadline) {
      & $Adb wait-for-device 2>&1 | Out-Null
      $bc = (AdbShell "getprop sys.boot_completed").Trim()
      if ($bc -eq "1") { $booted = $true; break }
      Start-Sleep -Seconds 5
    }
  }
  if (-not $booted) { Write-Host "[-] still no boot - aborting (check USB manually)"; exit 1 }
  Write-Host "[.] booted; settling 85s (lets early-boot activity drain)..."
  Start-Sleep -Seconds 85

  # 2. launch the race (setsid: survives adb session close)
  $n = Get-Random -Minimum 1000 -Maximum 9999
  Write-Host "[.] launching weapon race w$n (~3.5 min)..."
  AdbShell "sh /data/local/tmp/launch.sh $n" | Write-Host

  # 3. poll for root (up to 4 min)
  $deadline = (Get-Date).AddMinutes(4)
  $ok = $false
  while ((Get-Date) -lt $deadline) {
    if (Test-RootAlive) { $ok = $true; break }
    Start-Sleep -Seconds 10
  }
  if ($ok) {
    $idline = AdbShell "$SuCmd -c id"
    Write-Host "[+] ROOT ACHIEVED (attempt $attempt): $idline" -ForegroundColor Green
    Write-Host "[i] Root lives until the next reboot. Re-run this tool after rebooting."
    Write-Host "[i] Use it:  adb shell $SuCmd -c 'id'   or interactive:  adb shell $SuCmd"
    exit 0
  }
  $state = (& $Adb get-state 2>&1 | Out-String).Trim()
  $log = (AdbShell "grep -c rooted=1 /data/local/tmp/ghost_s29_w$n.log").Trim()
  Write-Host "[-] attempt $attempt failed (adb=$state rooted-lines=$log) - retrying with a fresh boot"
  if ($state -ne "device") { & $Adb wait-for-device 2>&1 | Out-Null }
}
Write-Host "[-] FAILED after $MaxAttempts attempts" -ForegroundColor Red
exit 1
