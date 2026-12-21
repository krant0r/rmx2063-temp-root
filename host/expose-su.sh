#!/system/bin/sh
# expose-su.sh - make the rmx2063-temp-root su daemon usable by regular apps.
#
# Root Checker (com.joeykrim.rootcheck) and friends resolve "su" through the
# app process PATH, which on this build is:
#   /product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:
#   /system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
#
# /system is dm-verity protected (dropping a file there corrupts the hash
# tree) and /system/xbin does not exist on this firmware. But /product/bin
# DOES exist, holds only 3 files, and is the FIRST PATH entry for every app.
# So we:
#   1) snapshot the stock /product/bin files (plain copy, NOT a bind mount -
#      / is MS_SHARED on Android, so a bind of /product/bin would join the
#      /product peer group and later mounts would replicate onto it),
#   2) overmount /product/bin with a writable, exec+suid tmpfs,
#   3) copy the 3 stock files back so nothing that expects them breaks,
#   4) drop the libc-free su client there as /product/bin/su (root:root,
#      0755, system_file label),
#   5) make sure any app uid can traverse to and connect the daemon socket.
#
# The client MUST be su_client_fs (exploit/src/su_client_freestanding.c),
# NOT the glibc-static daemon binary: zygote installs a seccomp-bpf filter
# in every app process (NoNewPrivs), it survives fork+execve, and a
# glibc-static child is silently killed before main() by it. The libc-free
# client only issues socket/connect/ppoll/read/write/close - all inside
# the app seccomp policy - so Runtime.exec("su") from any app reaches the
# daemon and gets uid=0. NO setuid bits either: an execve cred transition
# trips OPLUS_ROOT_CHECK (see README 3.1) and the process tree is killed.
#
# In-memory only, like everything else from this toolset: a reboot removes
# the tmpfs and restores the fully stock /product/bin. Re-run after each
# .\root.ps1 cycle.
#
# Usage (needs the daemon alive, i.e. root already achieved):
#   adb push bin/su_client_fs  /data/local/tmp/su_client_fs
#   adb push expose-su.sh      /data/local/tmp/expose-su.sh
#   adb shell "/data/local/tmp/su -c 'sh /data/local/tmp/expose-su.sh'"
set -u

SOCK=/data/local/tmp/temp_su.sock
FSBIN=/data/local/tmp/su_client_fs
BK=/data/local/tmp/pb_backup

if [ "$(id -u)" != "0" ]; then
  echo "[-] need root: run via /data/local/tmp/su -c 'sh /data/local/tmp/expose-su.sh'"
  exit 1
fi

if [ ! -S "$SOCK" ]; then
  echo "[-] daemon socket $SOCK missing - is the temp root still alive?"
  exit 1
fi

if [ ! -f "$FSBIN" ]; then
  echo "[-] $FSBIN missing - push bin/su_client_fs first (see host/expose-su.ps1)"
  exit 1
fi
# adb push leaves 0644 (no exec bit) - fix before use
chmod 0755 "$FSBIN" 2>/dev/null

# 0) undo any previous (half-finished) attempt first
n=0
while grep -q " /product/bin " /proc/mounts && [ $n -lt 5 ]; do
  umount /product/bin || break
  n=$((n+1))
done
n=0
while grep -q " /data/local/tmp/pb_orig " /proc/mounts && [ $n -lt 5 ]; do
  umount /data/local/tmp/pb_orig || break
  n=$((n+1))
done

# 1) snapshot the stock files (plain copy on /data, immune to propagation)
if [ ! -f "$BK/nandswap_tool" ]; then
  mkdir -p "$BK"
  cp -af /product/bin/. "$BK"/ || { echo "[-] snapshot of /product/bin failed"; exit 1; }
fi
if [ ! -f "$BK/nandswap_tool" ]; then
  echo "[-] snapshot incomplete"; exit 1
fi

# 2) overmount /product/bin with a writable tmpfs that allows exec + suid
mount -t tmpfs -o rw,exec,suid,mode=0755,uid=0,gid=0 tmpfs /product/bin || {
  echo "[-] tmpfs mount on /product/bin failed"; exit 1; }
if grep -q " /product/bin .*noexec" /proc/mounts; then
  echo "[-] tmpfs came up noexec"; exit 1
fi

# 3) restore the stock files into the tmpfs copy
cp -a "$BK"/. /product/bin/ || { echo "[-] restoring stock files failed"; exit 1; }

# 4) install the libc-free su client where every app PATH finds it first
cp "$FSBIN" /product/bin/su
chown 0:0 /product/bin/su
chmod 0755 /product/bin/su
chcon u:object_r:system_file:s0 /product/bin/su 2>/dev/null

# 5) let untrusted app uids reach the daemon socket (traversal + connect)
chmod 0666 "$SOCK"
for d in /data /data/local /data/local/tmp; do
  p=$(stat -c %a "$d" 2>/dev/null || echo 000)
  case "$((p % 2))" in
    1) : ;;
    *) chmod o+x "$d" 2>/dev/null ;;
  esac
done

echo "[+] su client : $(ls -l /product/bin/su)"
echo "[+] socket    : $(ls -l $SOCK)"
echo "[+] tmpfs     : $(grep ' /product/bin ' /proc/mounts)"
echo "[+] stock kept: $(ls /product/bin | tr '\n' ' ')"
echo "[i] probe from a NON-root uid:  adb shell 'echo \"exec id\" | /product/bin/su'"
