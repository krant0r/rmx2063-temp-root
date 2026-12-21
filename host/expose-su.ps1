# expose-su.ps1 - push and run expose-su.sh on the phone.
#
# Makes the rmx2063-temp-root su daemon visible to regular Android apps so
# that root-detection apps (Root Checker, etc.) actually find and use it:
#   - /product/bin/su  (tmpfs overmount, first entry of every app's PATH;
#     the libc-free client - glibc-static children are killed by the zygote
#     seccomp filter before main(), see exploit/src/su_client_freestanding.c)
#   - world-connectable daemon socket /data/local/tmp/temp_su.sock
#
# Requires the temp root to be alive (run .\root.ps1 first). In-memory only,
# gone after the next reboot - re-run after each root cycle.
#
# Usage:
#   .\expose-su.ps1                    # assumes root is already alive
#   .\expose-su.ps1 -Adb C:\platform-tools\adb.exe
param(
  [string]$Adb = "adb"
)

$ErrorActionPreference = "Continue"
$Root = Split-Path $PSScriptRoot -Parent
$Script = Join-Path $PSScriptRoot "expose-su.sh"
$Client = Join-Path $Root "bin\su_client_fs"

if (-not (Test-Path $Script)) { throw "expose-su.sh not found next to this script" }
if (-not (Test-Path $Client)) { throw "bin\su_client_fs not found in the repo" }

& $Adb push $Client /data/local/tmp/su_client_fs | Out-Host
if ($LASTEXITCODE -ne 0) { throw "adb push su_client_fs failed" }

& $Adb push $Script /data/local/tmp/expose-su.sh | Out-Host
if ($LASTEXITCODE -ne 0) { throw "adb push expose-su.sh failed" }

& $Adb shell "/data/local/tmp/su -c 'sh /data/local/tmp/expose-su.sh'"
if ($LASTEXITCODE -ne 0) { throw "expose-su.sh failed on the device" }

# quick end-to-end probe from the plain shell user (no root, no tty):
# exactly the Runtime.exec("su") + "exec id" pattern Root Checker uses.
"--- probe (shell uid, pipes only):"
& $Adb shell 'echo "exec id" | /product/bin/su'
