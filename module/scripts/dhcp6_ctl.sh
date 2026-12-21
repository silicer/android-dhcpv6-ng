#!/system/bin/sh
# dhcp6_ctl.sh - Lifecycle controller for unified dhcp6na v2.0 daemon

DATA_DIR="/data/adb/dhcpv6_ng"
RUN_DIR="$DATA_DIR/run"
CONF_FILE="$DATA_DIR/dhcp6.conf"
DUID_FILE="$DATA_DIR/duid"
DNS_SCRIPT="$DATA_DIR/scripts/dhcp6_dns.sh"
PID_FILE="$RUN_DIR/dhcp6na.pid"
LOG_FILE="$RUN_DIR/dhcp6.log"
STATUS_FILE="$RUN_DIR/status.json"
MODDIR_FILE="$RUN_DIR/moddir"

mkdir -p "$RUN_DIR"

is_dhcp6na_pid() {
  chk_pid="$1"
  case "$chk_pid" in
    ""|*[!0-9]*) return 1 ;;
  esac
  kill -0 "$chk_pid" 2>/dev/null || return 1
  [ -r "/proc/$chk_pid/comm" ] || return 1
  grep -q '^dhcp6na' "/proc/$chk_pid/comm" 2>/dev/null
}

read_live_pid() {
  if [ -f "$PID_FILE" ]; then
    p="$(cat "$PID_FILE" 2>/dev/null)"
    if is_dhcp6na_pid "$p"; then
      echo "$p"
      return 0
    fi
  fi
  return 1
}

find_binary() {
  abi="$(getprop ro.product.cpu.abi 2>/dev/null)"
  if [ -x "$DATA_DIR/bin/dhcp6na" ]; then
    echo "$DATA_DIR/bin/dhcp6na"
  elif [ -x "$DATA_DIR/bin/dhcp6na-$abi" ]; then
    echo "$DATA_DIR/bin/dhcp6na-$abi"
  else
    echo ""
  fi
}

resolve_moddir() {
  if [ -n "$1" ] && [ -d "$1" ]; then
    echo "$1"
    return
  fi
  if [ -f "$MODDIR_FILE" ]; then
    saved="$(cat "$MODDIR_FILE" 2>/dev/null)"
    if [ -n "$saved" ] && [ -d "$saved" ]; then
      echo "$saved"
      return
    fi
  fi
  if [ -d "/data/adb/modules/dhcpv6_ng" ]; then
    echo "/data/adb/modules/dhcpv6_ng"
  fi
}

cmd_start() {
  if live_pid="$(read_live_pid)"; then
    echo "dhcp6na already running (PID $live_pid)"
    return 0
  fi

  mod_dir="$(resolve_moddir "$1")"
  if [ -n "$mod_dir" ]; then
    echo "$mod_dir" > "$MODDIR_FILE"
    if [ -f "$mod_dir/disable" ] || [ -f "$mod_dir/remove" ]; then
      echo "Module is disabled or marked for removal; skipping start"
      return 0
    fi
  fi

  bin="$(find_binary)"
  if [ -z "$bin" ]; then
    echo "Error: dhcp6na binary not found in $DATA_DIR/bin/" >&2
    return 1
  fi

  if [ -n "$mod_dir" ]; then
    "$bin" -c "$CONF_FILE" -d "$DUID_FILE" -n "$DNS_SCRIPT" -p "$PID_FILE" -l "$LOG_FILE" -s "$STATUS_FILE" -m "$mod_dir" >/dev/null 2>&1 &
  else
    "$bin" -c "$CONF_FILE" -d "$DUID_FILE" -n "$DNS_SCRIPT" -p "$PID_FILE" -l "$LOG_FILE" -s "$STATUS_FILE" >/dev/null 2>&1 &
  fi
  child_pid=$!
  sleep 0.1 2>/dev/null || sleep 1
  if kill -0 "$child_pid" 2>/dev/null; then
    if [ ! -f "$PID_FILE" ]; then
      tmp_pid="${PID_FILE}.tmp.$$"
      echo "$child_pid" > "$tmp_pid" && mv -f "$tmp_pid" "$PID_FILE"
    fi
    echo "Started dhcp6na (PID $child_pid)"
    return 0
  fi
  echo "Failed to start dhcp6na; check $LOG_FILE" >&2
  return 1
}

cmd_stop() {
  if [ -f "$PID_FILE" ]; then
    spid="$(cat "$PID_FILE" 2>/dev/null)"
    if is_dhcp6na_pid "$spid"; then
      kill "$spid" 2>/dev/null
      wait_i=0
      while [ "$wait_i" -lt 30 ] && is_dhcp6na_pid "$spid"; do
        sleep 0.1 2>/dev/null || sleep 1
        wait_i=$((wait_i + 1))
      done
      if is_dhcp6na_pid "$spid"; then
        kill -9 "$spid" 2>/dev/null
        sleep 0.1 2>/dev/null || sleep 1
      fi
    fi
    rm -f "$PID_FILE"
  fi
  if [ -x "$DNS_SCRIPT" ]; then
    "$DNS_SCRIPT" clear-all >/dev/null 2>&1 || true
  fi
}

cmd_signal() {
  sig="$1"
  if live_pid="$(read_live_pid)"; then
    kill "-$sig" "$live_pid" 2>/dev/null
    return $?
  fi
  echo "dhcp6na is not running" >&2
  return 1
}

cmd_cleanup() {
  for pf in "$RUN_DIR"/dhcp6na*.pid; do
    [ -f "$pf" ] || continue
    spid="$(cat "$pf" 2>/dev/null)"
    if ! is_dhcp6na_pid "$spid"; then
      rm -f "$pf"
    fi
  done
  for ld in "$RUN_DIR"/lock_*; do
    [ -e "$ld" ] || continue
    rm -rf "$ld"
  done
  rm -f "$RUN_DIR"/ll_* "$RUN_DIR"/monitor.fifo "$RUN_DIR"/monitor.pid \
        "$RUN_DIR"/*.tmp.* "$DATA_DIR"/duid.tmp.*
  if ! read_live_pid >/dev/null 2>&1; then
    [ -x "$DNS_SCRIPT" ] && "$DNS_SCRIPT" clear-all >/dev/null 2>&1
    rm -f "$RUN_DIR"/lease_*
  fi
}

cmd_status() {
  if live_pid="$(read_live_pid)"; then
    echo "RUNNING (PID $live_pid)"
    return 0
  fi
  echo "STOPPED"
  return 1
}

case "$1" in
  start)
    cmd_start "$2"
    ;;
  stop)
    cmd_stop
    ;;
  restart)
    cmd_stop
    cmd_start "$2"
    ;;
  reload)
    cmd_signal HUP
    ;;
  renew)
    cmd_signal USR2
    ;;
  refresh)
    if cmd_signal USR1; then
      sleep 0.15 2>/dev/null || sleep 1
    fi
    ;;
  status)
    cmd_status
    ;;
  cleanup)
    cmd_cleanup
    ;;
  *)
    echo "Usage: $0 {start|stop|restart|reload|renew|refresh|status|cleanup} [moddir]"
    exit 1
    ;;
esac
