#!/system/bin/sh
# launch.sh - on-device weapon launcher (survives adb session close).
# Usage: sh /data/local/tmp/launch.sh [N]   (N = attempt number, used in log names)
N=${1:-0}
setsid sh -c 'GHOSTLOCK_TAG=29 GHOSTLOCK_LOG=/data/local/tmp/ghost_s29_w'$N'.log /data/local/tmp/ghost_s28 > /data/local/tmp/s29_w'$N'.txt 2>&1' < /dev/null > /dev/null 2>&1 &
echo "launched w$N pid=$!"
