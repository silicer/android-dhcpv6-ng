#!/system/bin/sh
# service.sh - Boot-time monitor using native `ip -6 monitor` (zero external busybox/inotifyd dependency)

MODDIR="${0%/*}"
DATA_DIR="/data/adb/dhcpv6_ng"
MANAGER="$DATA_DIR/scripts/dhcp6_manager.sh"
LOG_FILE="$DATA_DIR/run/dhcp6.log"
FIFO_PATH="$DATA_DIR/run/monitor.fifo"
MONITOR_PID_FILE="$DATA_DIR/run/monitor.pid"
CAPTIVE_BACKUP="$DATA_DIR/run/captive_portal_mode.orig"

# Wait for Android boot completion and netd readiness
until [ "$(getprop sys.boot_completed)" = "1" ]; do
  sleep 2
done
sleep 3

[ -x "$MANAGER" ] || exit 0
mkdir -p "$DATA_DIR/run"

# Clean stale runtime PID/lock files left from previous boot
"$MANAGER" cleanup

# Load configuration
[ -f "$DATA_DIR/dhcp6.conf" ] && . "$DATA_DIR/dhcp6.conf"

sync_captive_portal() {
  if [ "${DISABLE_CAPTIVE_PORTAL:-0}" = "1" ]; then
    if [ ! -f "$CAPTIVE_BACKUP" ]; then
      orig_mode="$(settings get global captive_portal_mode 2>/dev/null)"
      echo "${orig_mode:-null}" > "$CAPTIVE_BACKUP"
    fi
    settings put global captive_portal_mode 0 2>/dev/null
  elif [ -f "$CAPTIVE_BACKUP" ]; then
    orig_mode="$(cat "$CAPTIVE_BACKUP" 2>/dev/null)"
    if [ -n "$orig_mode" ] && [ "$orig_mode" != "null" ]; then
      settings put global captive_portal_mode "$orig_mode" 2>/dev/null
    else
      settings delete global captive_portal_mode 2>/dev/null
    fi
    rm -f "$CAPTIVE_BACKUP"
  fi
}

matches_iface() {
  case "$1" in
    *": ${2}:"*|*": ${2} "*|*": ${2}	"*|*": ${2}@"*) return 0 ;;
    *) return 1 ;;
  esac
}

stop_all_ifaces() {
  [ -f "$DATA_DIR/dhcp6.conf" ] && . "$DATA_DIR/dhcp6.conf"
  for iface in ${INTERFACES:-wlan0}; do
    "$MANAGER" stop "$iface"
  done
}

sync_captive_portal

# Initial pass for already-connected interfaces
for iface in ${INTERFACES:-wlan0}; do
  "$MANAGER" check "$iface"
done

# Watchdog to wake ip -6 monitor promptly when module is disabled or removed
(
  while [ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ]; do
    sleep 30
  done
  if [ -f "$MONITOR_PID_FILE" ]; then
    mpid="$(cat "$MONITOR_PID_FILE" 2>/dev/null)"
    if [ -n "$mpid" ] && grep -q '^ip' "/proc/$mpid/comm" 2>/dev/null; then
      kill "$mpid" 2>/dev/null
    fi
  fi
) &

# Event-driven loop via native iproute2 monitor (no polling, minimal battery impact)
(
  while [ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ]; do
    rm -f "$FIFO_PATH" "$MONITOR_PID_FILE"
    if mkfifo "$FIFO_PATH" 2>/dev/null; then
      ip -6 monitor link addr >"$FIFO_PATH" 2>/dev/null &
      mon_pid=$!
      echo "$mon_pid" > "$MONITOR_PID_FILE"
      while IFS= read -r line; do
        if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
          break
        fi
        [ -f "$DATA_DIR/dhcp6.conf" ] && . "$DATA_DIR/dhcp6.conf"
        sync_captive_portal
        for iface in ${INTERFACES:-wlan0}; do
          if matches_iface "$line" "$iface"; then
            "$MANAGER" check "$iface"
          fi
        done
      done <"$FIFO_PATH"
      kill "$mon_pid" 2>/dev/null
      wait "$mon_pid" 2>/dev/null
      rm -f "$FIFO_PATH" "$MONITOR_PID_FILE"
    else
      ip -6 monitor link addr 2>/dev/null | while IFS= read -r line; do
        if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
          break
        fi
        [ -f "$DATA_DIR/dhcp6.conf" ] && . "$DATA_DIR/dhcp6.conf"
        sync_captive_portal
        for iface in ${INTERFACES:-wlan0}; do
          if matches_iface "$line" "$iface"; then
            "$MANAGER" check "$iface"
          fi
        done
      done
    fi

    if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
      stop_all_ifaces
      break
    fi
    echo "$(date '+%Y-%m-%d %H:%M:%S') [service] ip -6 monitor exited unexpectedly, restarting in 5s" >> "$LOG_FILE"
    sleep 5
  done
) &
