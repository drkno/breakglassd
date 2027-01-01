#!/bin/sh
# QNAP QuTS hero / QTS launcher and supervisor for breakglassd.
#
# Install:
#   1. Copy the static x86_64-unknown-linux-musl binary, config and authorized_keys to
#      /etc/config/.breakglass/ (on the system partition, NOT on a storage pool)
#   2. Copy this script to /etc/config/.breakglass/start.sh (chmod 700)
#   3. Mount DOM partition 6 via:
#        BOOT_PD=$(/sbin/hal_app --get_boot_pd port_id=0)
#        mkdir -p /tmp/config && mount -t ext2 "${BOOT_PD}6" /tmp/config
#      Append:
#        [ -x /etc/config/.breakglass/start.sh ] && /etc/config/.breakglass/start.sh
#      to /tmp/config/autorun.sh (chmod 755), sync, and umount /tmp/config.
#
# The daemon is restarted whenever it exits, including while its bind address is not up
# yet. Problems go to the kernel log: dmesg | grep breakglassd
# Startup details and the request audit trail are not written there, because the kernel log
# may be readable by every user and is needed for diagnostics. Set syslog_udp to keep them.
# To stop it, kill the supervisor first: kill "$(cat /var/run/breakglassd-supervisor.pid)"
# and then: killall breakglassd

BG_DIR="/etc/config/.breakglass"
PID_FILE="/var/run/breakglassd-supervisor.pid"

# The PID may since have been reused, so check that it really is this script.
is_supervisor() {
    [ -n "$1" ] && kill -0 "$1" 2>/dev/null && grep -q "${0##*/}" "/proc/$1/cmdline" 2>/dev/null
}

uptime_secs() {
    read -r up _ < /proc/uptime
    echo "${up%%.*}"
}

if [ -f "$PID_FILE" ] && is_supervisor "$(cat "$PID_FILE")"; then
    exit 0
fi
if pidof breakglassd >/dev/null 2>&1; then
    exit 0
fi

LOG=/dev/null
[ -w /dev/kmsg ] && LOG=/dev/kmsg

(
    trap '' HUP
    ulimit -l unlimited 2>/dev/null || true
    failures=0
    while :; do
        started=$(uptime_secs)
        "$BG_DIR/breakglassd" --config "$BG_DIR/breakglassd.conf" --log-problems-only
        code=$?
        # After a healthy run, go back to quick restarts.
        [ $(($(uptime_secs) - started)) -ge 60 ] && failures=0
        failures=$((failures + 1))
        # Retry every 5s for the first minute or so, then once a minute.
        delay=5
        [ "$failures" -gt 12 ] && delay=60
        echo "breakglassd: exited with code $code, restarting in ${delay}s" >&2
        sleep "$delay"
    done
) </dev/null >/dev/null 2>"$LOG" &
echo "$!" > "$PID_FILE"
