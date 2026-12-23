# Temporary root for realme 6 Pro (RMX2063 / RMX2061, firmware C.23)

A complete, reproducible **temporary root** (kernel LPE) for the **locked,
stock** realme 6 Pro RMX2063 on firmware **C.23** — no bootloader unlock, no
modified images, nothing flashed. Root lives until the next reboot; re-running
the tool after a reboot brings it back.

The heavy lifting is done by a from-scratch port of the **GhostLock /
IonStack** kernel exploit class to this device's 4.14.180 Qualcomm kernel,
combined with a KGSL (Adreno GPU driver) memory-disclosure primitive and a
bypass of OPPO's in-kernel anti-root monitor.

> **DISCLAIMER**
> This project is for **authorized security research and educational purposes
> only**. Only use it on devices you own or are explicitly authorized to test.
> The exploit races the kernel and can trigger a kernel panic (the phone
> reboots itself and you simply retry). The author assumes no liability for
> any misuse or damage.

---

## 1. Tested device / firmware

| Field            | Value |
|------------------|-------|
| Device           | realme 6 Pro (RMX2063, Russian variant RMX2063RU) |
| SoC              | Qualcomm SM7125 "atoll" (Snapdragon 720G), Adreno 618 |
| Android          | 11 (RKQ1.201112.002) |
| Firmware / OTA   | `RMX2063RU_11_C.23_1230_202204141952-004` (display id `RMX2063_11_C.23`) |
| Security patch   | 2022-04-05 |
| Kernel           | `4.14.180-perf+ #1 SMP PREEMPT Thu Apr 14 18:16:48 CST 2022` (aarch64) |
| Fingerprint      | `realme/RMX2063RU/RMX2063L1:11/RKQ1.201112.002/1649930822385:user/release-keys` |
| Bootloader state | **locked** (verified boot green, dm-verity enforcing) |

**Also confirmed working (2026-12): RMX2061** — the realme 6 Pro variant with
the same SM7125 SoC. Same tool, same binaries, same `oppo-rmx2063-c23`
offsets: its C.23 firmware ships the same kernel build, so no changes are
needed.

The kernel symbol offsets in `exploit/targets/oppo-rmx2063-c23/target.h` are
**build-specific**: they are taken from the exact kernel image above. A
different firmware build (or even a different compilation of the same source)
needs regenerated offsets — an offset that is wrong by as little as `0x8000`
reliably panics the kernel.

## 2. What you get

- `uid=0(root) gid=0(root) groups=0(root) context=u:r:kernel:s0` — full root
  in the running session, via a static `su` daemon:
  ```
  adb shell /data/local/tmp/su -c 'id'
  adb shell /data/local/tmp/su            # interactive root shell
  ```
- SELinux is switched to permissive by the exploit (root processes run in the
  `kernel_t` context from `init_cred`, which needs permissive mode).
- **Temporary**: everything lives in memory and `/data/local/tmp/`; a reboot
  reverts to the fully stock, locked state.
- This is **not** a bootloader unlock: flashing, fastboot and the lock state
  are not touched.

## 3. How it works (exploit chain)

```
1. KGSL stale-page disclosure (CVE-2022-25664 class)
     The in-tree Adreno driver maps user pages into the GPU address space
     with no CPU-cache maintenance (fixed only in the 2022-10 QC bulletins;
     this build is SPL 2022-04-05). A CP_MEM_WRITE command copies the
     previous DRAM content of freed ring pages into a user buffer.
     -> leaks the kernel stack pages of dying child processes, gated on
        this process's own pid appearing in the scheduler switch trace.
2. Identity + reclaim choreography
     The freed stack page (holding our target's task_struct pointers) is
     steered through the buddy allocator back to a spray that lands
     attacker-controlled content on it (kill-based pinning, slab-discard
     oracles, LIFO ordering).
3. futex PI use-after-free (CVE-2026-43499 "GhostLock" class)
     v4.14-Qualcomm variant: on this OPPO kernel a timed requeue-pi waiter
     leaves a dangling pi_blocked_on (the upstream 4.14 code cleans it; the
     OPPO SM7125 tree keeps it), which is what the public 6.x exploits use.
     A pselect() fd_set copy reinterprets the freed waiter as a fake object,
     yielding the initial kernel write.
4. ashmem_fops -> configfs fake-fileops object -> write-only kernel R/W
     The read primitive would panic on this kernel's 4.19-era layout, so the
     chain is built write-only (configfs pwrite through a fake fops pointer).
5. cred swap via a "sacrifice writer"
     A forked child (with a stale uid-2000 cred) patches the parent's cred
     struct while the parent spins on a MAP_SHARED flag in pure userspace -
     ZERO syscalls during the swap.
     This defeats OPPO's OPLUS_ROOT_CHECK: the vendor hooks every native
     syscall (el0_svc), snapshots caller cred before/after each syscall and
     kills the whole process tree when it observes a uid transition. With no
     syscall spanning the swap, the monitor is blind to it.
6. Hardening disarmed, su installed
     audit_backlog_limit/audit_backlog_wait_time/audit_rate_limit are zeroed
     (an AVC backlog would otherwise sleep inside syscalls for up to 60 s),
     SELinux is set permissive, then the weapon installs and starts the
     static su daemon (/data/local/tmp/su, socket temp_su.sock).
```

Full stage-by-stage analysis: `exploit/src/*.c` (heavily commented),
`report.md` history and the dossier links in section 10.

### 3.1 OPLUS_ROOT_CHECK — OPPO's in-kernel anti-root monitor

Step 5 above is the part of the chain that has to *survive* this monitor.
Details (all addresses are C.23-build offsets, regenerated like every other
offset — see `exploit/targets/oppo-rmx2063-c23/target.h`):

**How it works.** OPPO compiles a wrapper into the kernel: the arm64 native
syscall entry (`el0_svc`) is wrapped by `oplus_root_check`
(`0xffffff80080a229c` in this build). For **every syscall of every
userspace process** the wrapper

1. snapshots the caller's `cred->{uid, euid, fsuid}` at syscall ENTRY,
2. runs the real syscall,
3. re-reads the same fields at EXIT and compares.

A uid transition observed **inside one syscall** is classified as an
escalation attempt and fires
`oplus_root_check_succ -> kevent_send_to_user` (init then SIGKILLs the
whole process tree ~5 s later) + `msleep(5000)` inside the offending
syscall + `oplus_root_reboot -> do_group_exit(SIGKILL)` — the offending
process is dead either way (s28 weapon-1 confirmed the kernel-side
`oplus_root_check_succ ... curr_uid@@0` line right before dying).

**What it fires on / ignores:**

| Situation | Monitor's view |
|---|---|
| exec of a setuid-root binary from a non-root uid (execve transitions the caller's cred mid-syscall) | **FIRES** — caller tree SIGKILLed (externally it looks like a bare `Killed`) |
| a process patching **its own** cred from inside a syscall | **FIRES** (how weapon-1 died: it wrote its own `task->cred` inside its own `pwrite64`) |
| a syscall that merely *blocks* across a cred swap done by somebody else | **FIRES** — entry vs exit snapshots differ (w4 lesson: a `wait4`/`waitpid` straddling the swap observed 2000->0) |
| uid changes via the whitelisted uid syscalls (`setuid`/`setgid`/`setreuid`/`setregid`/`setresuid`/`setresgid`, plus `flock`/`msync`/`readv`/`writev`/`getsid`/`sysctl` in the vendor table — full list in `target.h`) | ignored — legitimate transitions |
| a process that is **already uid 0 at syscall entry** (kernel threads; everything this tool spawns after the swap) | **early-out ("was-root")** — the wrapper never re-checks creds it did not see change |

**How the tool stays invisible to it:**

- *The swap spans zero syscalls.* The "sacrifice writer" is a forked child
  that patches the **parent's** `task->cred`/`real_cred` (to `init_cred`)
  while the parent spins on a MAP_SHARED flag in pure userspace — no
  syscall entry, no snapshot, nothing to compare.
- *The writer never touches its own cred*: uid 2000 before == after every
  one of its own syscalls, so the wrapper sees a stable, boring caller.
- *Everything downstream is root-from-birth.* After the swap, the weapon,
  the su daemon and every daemon child snapshot uid==0 at every syscall
  entry and take the was-root early-out — the same path as kernel threads.
  For the rest of the session the monitor is structurally blind to
  anything root does.
- *The `is_unlocked()` shortcut is deliberately NOT used.* The wrapper can
  also be skipped by `is_unlocked()` (`*(u32*)OPLUS_UNLOCK_FLAG == 1`), but
  that word lives in `__ro_after_init` (`0xe4ea51..0xe53450`) and writing
  it **panics** the kernel (strict ro-after-init; proven in s28 weapon-3).
- *Audit subsystem disarmed first (w5).* Permissive + kernel_t makes every
  root-process syscall emit AVC denials; with the stock backlog limit of
  64, `audit_log_start()` sleeps up to 60 s **inside** syscalls once the
  backlog fills — hung syscalls and a frozen session. Before the swap the
  writer lifts `audit_backlog_limit` (`0x23bf3cc` -> `0x1000000`) and
  zeroes `audit_backlog_wait_time` (`0x23bf3e0`) and `audit_rate_limit`
  (`0x2779540`) — plain RW `.data` ints, no cred change, so the wrapper
  ignores those writes too.

**Practical rules while root is alive** (empirically confirmed):

- Never leave a su binary `setuid`/`setgid` (e.g. `chmod 06755`) where a
  non-root uid — an app or `adb shell` — may exec it: the execve cred
  transition fires the monitor and the caller's process tree is killed.
  The daemon-client `su` gets root from the socket, not from file bits:
  keep it plain `0755`.
- Root-from-birth processes are free to do anything: `su -c '...'` and the
  interactive daemon sessions are invisible to the monitor.
- 2026-12-21 note: one orderly, framework-initiated phone reboot (no kernel
  panic, `oppo_reboot` marker in pstore) was observed during a Root Checker
  "Verify" run right after an app-context `su` exec — the exact requester
  is still being identified via logcat; the setuid tree-kill above is a
  separate, confirmed effect of the same monitor.

## 4. Reliability

- The race succeeds on roughly **4 of 5 boots**. The failure modes are:
  - kernel panic (~1/5): the phone reboots itself; just retry;
  - payload killed with device alive: retry.
- `host/root.ps1` automates the whole cycle (reboot -> wait -> race ->
  verify -> retry), so in practice you get root within 1-3 cycles
  (~8-10 minutes each). During development the chain was verified over
  12+ consecutive weapon boots plus repeated automated cycles.
- **Exactly one race attempt per boot**: if you run the weapon manually,
  reboot before trying again.

## 5. Requirements

- Windows 8.1/10/11 with PowerShell 5.1+ (the host script; porting it to
  bash is trivial - it only calls adb)
- [Android platform-tools](https://developer.android.com/tools/releases/platform-tools)
  (`adb`) in PATH, or pass `-Adb <path>`
- USB debugging enabled and authorized on the phone
- The phone's data must be decrypted at the moment of the race (screen
  unlocked at least once after boot - the tool's 85 s settle time plus normal
  boot flow covers this when the device has no lockscreen credential)

## 6. Quick start (step by step)

```powershell
# 0) install platform-tools, enable USB debugging on the phone, plug in USB
#    (if the phone asks, allow "File transfer" mode and authorize this PC)

# 1) check the connection
adb devices            # must show the device as "device"

# 2) run the tool (from the repo root)
cd host
.\root.ps1 -CheckOnly  # optional: is root already alive?

# 3) full cycle (this REBOOTS the phone!)
.\root.ps1

# ... the tool reboots, waits for boot, races the exploit (~3.5 min),
# ... verifies, and retries automatically on a bad boot.

# 4) success looks like:
#    [+] ROOT ACHIEVED (attempt 1): uid=0(root) gid=0(root) groups=0(root) context=u:r:kernel:s0

# 5) use it (adb shell; the daemon client lives at /data/local/tmp/su -
#    apps see a SEPARATE client at /product/bin/su created by expose-su.ps1)
adb shell /data/local/tmp/su -c 'id'
adb shell /data/local/tmp/su -c 'dmesg | head'
adb shell /data/local/tmp/su          # interactive root shell

# 6) dump partitions while root is alive (optional); one partition inline
#    (PowerShell 5.1: OUTER double quotes, INNER single quotes):
adb shell "/data/local/tmp/su -c 'dd if=/dev/block/by-name/devinfo of=/data/local/tmp/devinfo.img bs=4096'"
adb pull /data/local/tmp/devinfo.img .
#    dumping ALL partitions at once -> "Dumping all partitions" below

# 7) after any reboot, root is gone -> just run .\root.ps1 again
```

If PowerShell blocks the script:
`powershell -ExecutionPolicy Bypass -File .\root.ps1`

Manual usage (no host script), mirroring what the tool does:

```bash
adb reboot
# wait for full boot + ~85 seconds
adb push bin/ghost_s28 /data/local/tmp/ghost_s28
adb push bin/su        /data/local/tmp/su
adb push bin/launch.sh /data/local/tmp/launch.sh
adb shell chmod 755 /data/local/tmp/ghost_s28 /data/local/tmp/su /data/local/tmp/launch.sh
adb shell "setsid sh -c 'GHOSTLOCK_TAG=29 GHOSTLOCK_LOG=/data/local/tmp/ghost.log /data/local/tmp/ghost_s28 > /data/local/tmp/run.txt 2>&1' < /dev/null > /dev/null 2>&1 &"
# wait ~3.5 minutes, then:
adb shell "/data/local/tmp/su -c id"
```

### Dumping all partitions

While root is alive, every partition is readable through the su daemon
(a plain `adb shell` user gets SELinux `Permission denied` on
`/dev/block/by-name/*`). The full boot-chain dump used for the ABL / XBL /
TZ / keymaster analysis of this device was taken exactly this way:
**36 partitions, ~221 MB total, every image md5-verified on the device and
re-verified on the host after the pull (36/36 OK)**.

PowerShell 5.1 mangles nested quotes in long adb one-liners, so the
reliable pattern is a pushed script executed via the su daemon.
Save this as `dump.sh` (**LF** line endings, not CRLF):

```sh
mkdir -p /data/local/tmp/dumps
cd /data/local/tmp/dumps
for p in xbl xbl_config abl tz hyp aop keymaster keymasterbak \
         uefisecapp uefisecappbak devinfo uefivarstore vbmeta vbmetabak \
         vbmeta_system vbmeta_vendor boot bootbak dtbo dtbobak ssd secdata \
         multiimgoem qupfw opporeserve1 spunvm keystore mdtpsecapp devcfg \
         featenabler imagefv modemst1 modemst2 fsc fsg misc; do
  dd if=/dev/block/by-name/$p of=$p.img bs=1048576 2>/dev/null
done
md5sum *.img > md5.txt
```

Push it, run it as root, pull the set back, and verify each host image
against the device-side md5 list:

```powershell
adb push dump.sh /data/local/tmp/dump.sh
adb shell "/data/local/tmp/su -c 'sh /data/local/tmp/dump.sh'"
adb pull /data/local/tmp/dumps .          # -> .\dumps\*.img + md5.txt

foreach ($line in Get-Content .\dumps\md5.txt) {
  $dev, $name = $line -split '  ', 2
  $hash = (Get-FileHash -Algorithm MD5 (Join-Path '.\dumps' $name)).Hash.ToLower()
  if ($dev -eq $hash) { "OK       $name" } else { "MISMATCH $name" }
}
```

Notes:

- `dd` without `count=` reads each block device to EOF, so every image is
  the full partition (devinfo comes out as exactly 4096 bytes, boot as the
  whole boot partition, and so on).
- The set is ~221 MB; make sure `/data/local/tmp` has ~300 MB free
  (`adb shell "/data/local/tmp/su -c 'df -h /data'"`).
- `mdtp` (32 MB of zeroes on this build) and `persist` are not in the list
  above - add them to the loop the same way if you want them.
- Keep the dump set (especially `devinfo.img`): it doubles as the rollback
  copy if you ever write a partition back with `dd`.

## 7. Making apps see su (Root Checker & friends)

Root-detection apps (e.g. Root Checker, `com.joeykrim.rootcheck`) verify
root by exec'ing `su` **from the app's own process** —
`Runtime.exec("su")`, then `exec id` on its stdin, then `uid=0` in the
output — plus `ls -l` over the standard su locations. The daemon alone is
invisible to them: nothing named `su` is in any PATH directory an app
searches, and `/system` cannot take a file (dm-verity, locked bootloader).
`host/expose-su.ps1` closes that gap once root is alive:

```powershell
cd host
.\expose-su.ps1
```

It pushes and runs `host/expose-su.sh` on the device, which (all
in-memory, gone after the next reboot):

1. overmounts `/product/bin` — the FIRST entry of every app's PATH on this
   build — with a writable tmpfs (`exec,suid` allowed) and restores its 3
   stock files, so nothing else changes;
2. installs the **libc-free** su client (`exploit/src/
   su_client_freestanding.c` -> `bin/su_client_fs`, ~5 KB, `-nostdlib`)
   as `/product/bin/su` — `root:root`, `0755`, `system_file` label;
3. keeps the daemon socket world-connectable (`0666`).

Two hard-won constraints are baked into that design:

- **The app-visible client must not be glibc-static.** Every app process
  carries a zygote-installed seccomp-bpf filter (`PR_SET_NO_NEW_PRIVS`),
  and the filter survives fork+execve. A statically linked glibc child
  (clone3 / rseq / getrandom in its startup) is killed **before main()** —
  silently, no tombstone, no SIGSYS — so the app's check just reports
  failure while the very same binary works fine from `adb shell`
  (`Seccomp: 0`). The freestanding client only issues
  socket/connect/ppoll/read/write/close, all inside the app policy.
  (Magisk/KernelSU ship bionic-static su binaries for exactly this
  reason; without an NDK, "no libc at all" is the guaranteed equivalent.)
  Note: aarch64 has no plain `poll` syscall — only `ppoll` (73) — a
  detail that bites exactly here.
- **No setuid bits on the client.** Exec'ing a setuid-root binary
  transitions the caller's cred inside one execve, which OPLUS_ROOT_CHECK
  classifies as an escalation and answers with a process-tree kill (see
  3.1). The client gets root from the daemon socket, so plain `0755` is
  both sufficient and the only safe choice.

End-to-end result (Root Checker 6.5.0, "Verify Root", 2026-12-21):

![Root Checker: root access properly installed](docs/root-checker-success.jpg)

The app's stage 1 ("Superuser management application") still says "NOT
installed" — no SuperSU/Magisk Manager package exists — but the headline
verdict is canSU, and canSU now passes: the app-uid `su` exec returns
`uid=0(root) ... context=u:r:kernel:s0` through the daemon. After any
reboot: re-run `.\root.ps1`, then `.\expose-su.ps1`.

## 8. Building from source

Prebuilt binaries are in `bin/` (static aarch64, built with the Docker image
below). To rebuild:

```bash
# cross toolchain image (gcc-aarch64-linux-gnu)
docker build -t c23dev .

# the weapon (all offsets target the C.23 kernel image)
docker run --rm -v <repo-path>:/work c23dev \
  sh /work/exploit/build_rmx2063.sh
# -> /work/build/ghost  (push as /data/local/tmp/ghost_s28)

# the static su daemon
docker run --rm -v <repo-path>:/work c23dev \
  aarch64-linux-gnu-gcc -static -O2 -pthread -o /work/build/su \
  /work/exploit/src/su_daemon.c
# -> /work/build/su     (push as /data/local/tmp/su)

# the libc-free app-context su client (-> bin/su_client_fs, deployed to
# /product/bin/su by host/expose-su.ps1; aarch64 note: no plain poll
# syscall exists, only ppoll - the client uses ppoll with a NULL timeout)
docker run --rm -v <repo-path>:/work c23dev sh -c "\
  aarch64-linux-gnu-gcc -static -nostdlib -fno-stack-protector -fno-builtin \
  -O2 -Wl,-e,_start -o /work/build/su_client_fs \
  /work/exploit/src/su_client_freestanding.c"
```

Source layout:

```
exploit/
  build_rmx2063.sh              # weapon build (static aarch64)
  src/
    ghost_main.c                # weapon entry: leak -> reclaim -> race -> root
    kgsl_leak.c                 # CVE-2022-25664-class GPU stale-page leak
    main.c                      # futex requeue-pi UAF (GhostLock) port
    slide.c                     # KASLR slide leak
    util.c                      # kernel R/W helpers, KernelSnitch-style plumbing
    fops.c                      # fake-fops configfs primitive, cred swap,
                                 # OPLUS_ROOT_CHECK bypass, audit disarm,
                                 # su installer, signal diagnostics
    pipe.c                      # pipe_buffer physical R/W primitive
    root.c                      # task walk / cred patch / SELinux
    su_daemon.c                 # static su daemon (socket client/server, pty;
                                 # pipe-safe interactive client)
    su_client_freestanding.c    # libc-free su client for app contexts
                                 # (seccomp-safe: survives the zygote filter)
  targets/
    oppo-rmx2063-c23/target.h   # ALL kernel offsets for firmware C.23
  bin/                            # prebuilt ghost_s28 + su + su_client_fs
                                 # + launch.sh (checksums in CHECKSUMS.txt)
host/root.ps1                   # automation
Dockerfile                      # cross-build image
```

## 9. Troubleshooting

| Symptom | Meaning / fix |
|---|---|
| `[.] adb reboot...` then no device for minutes | The phone rebooted into charging/PTP USB mode. Switch USB mode on the phone to "File transfer" once; the tool waits up to 5 extra minutes. |
| `[-] attempt N failed (adb=device rooted-lines=0)` | Payload was killed or the race missed. The tool reboots and retries automatically. |
| `adb` drops mid-race, phone reboots by itself | Kernel panic (~1/5 of boots). Expected; the tool handles it. |
| `[-] root not alive` after a reboot | Correct: root is temporary. Run `.\root.ps1` again. |
| `su: cannot connect` right after success | Wait a few seconds for the daemon socket; check `/data/local/tmp/s29_w*.txt` and `/data/local/tmp/ghost_s29_w*.log` on the device. |
| Works on a different firmware? | Not without new offsets. Regenerate from your kernel image (see `exploit/src`, header comments) and update `targets/oppo-rmx2063-c23/target.h`. |

## 10. Credits & references

- **NebuSec** — original GhostLock / IonStack research and exploit framework
  for CVE-2026-43499 (Apache-2.0): https://github.com/NebuSec/CyberMeowfia
- CVE-2026-43499 (GhostLock, Linux kernel futex PI UAF):
  https://nvd.nist.gov/vuln/detail/CVE-2026-43499
- CVE-2022-25664 (Qualcomm KGSL use-after-free — the disclosure class used
  by the leak): https://nvd.nist.gov/vuln/detail/CVE-2022-25664
- Logitech G Cloud GhostLock port (SM7125, 4.14.190 — same SoC, reference
  for the 4.14-Qualcomm viability analysis):
  https://github.com/HYCQAQ/Logitech-G-Cloud-GhostLock-CVE-2026-43499
- smt878u-ionstack-poc (IonStack port family, reclaim choreography
  reference): https://github.com/Wtrwx/smt878u-ionstack-poc
- xpad2-ionstack-poc (IonStack on 4.19): https://github.com/yoyicue/xpad2-ionstack-poc
- KernelSnitch — futex-hash side channel (embedded under upstream terms).

The RMX2063 port itself (4.14-Qualcomm rework, KGSL leak, reclaim
choreography, OPLUS_ROOT_CHECK bypass, write-only configfs primitive, su
daemon) is original work for this repository.

## 11. Support / Donate

If this work saved you time and you'd like to say thanks, crypto donations are
welcome (entirely optional). Double-check the network before sending — funds
sent on the wrong chain are lost.

| Coin | Network | Address | Wallet |
|------|---------|---------|--------|
| USDT | Tron (TRC20) | `TVfoP2eLkeM2zW38Zf6g4VRQKpV4VxFjH2` | Bybit |
| USDT | TON | `UQB08EChq3dHr2MF5vCP_23uQJTKTX6Hwk_Tnv_VQUuFjdQl` | Bybit |
| USDT | TON | `UQBJTfcd5o78HGkJeJnPxeDZPsQA-5USQrRW65XhyWUa2BYb` | Telegram Wallet |

> All addresses use the upgraded TON format / native chains — **no Memo/Tag
> required.** Pick whichever network you already hold USDT on.

## 12. License

Apache-2.0 — see [LICENSE](LICENSE).
