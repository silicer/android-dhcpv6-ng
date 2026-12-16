#!/system/bin/sh
# dhcp6_manager.sh - Lifecycle manager for dhcp6na daemon

DATA_DIR="/data/adb/dhcpv6_ng"
RUN_DIR="$DATA_DIR/run"
LOG_FILE="$RUN_DIR/dhcp6.log"
HOOK_SCRIPT="$DATA_DIR/scripts/dhcp6_hook.sh"
DUID_FILE="$DATA_DIR/duid"

mkdir -p "$RUN_DIR"
[ -f "$DATA_DIR/dhcp6.conf" ] && . "$DATA_DIR/dhcp6.conf"

LOCK_IFACE=""

cleanup_lock() {
  [ -n "$LOCK_IFACE" ] && rmdir "$RUN_DIR/lock_${LOCK_IFACE}" 2>/dev/null
  LOCK_IFACE=""
}

trap cleanup_lock EXIT INT TERM

is_dhcp6na_pid() {
  chk_pid="$1"
  case "$chk_pid" in
    ""|*[!0-9]*) return 1 ;;
  esac
  kill -0 "$chk_pid" 2>/dev/null || return 1
  [ -r "/proc/$chk_pid/comm" ] || return 1
  grep -q '^dhcp6na' "/proc/$chk_pid/comm" 2>/dev/null
}

rotate_log() {
  if [ -f "$LOG_FILE" ]; then
    size="$(wc -c < "$LOG_FILE" 2>/dev/null | tr -d '[:space:]')"
    if [ -n "$size" ] && [ "$size" -gt 524288 ] 2>/dev/null; then
      mv -f "$LOG_FILE" "${LOG_FILE}.1"
    fi
  fi
}

log_info() {
  rotate_log
  echo "$(date '+%Y-%m-%d %H:%M:%S') [manager] $1" >> "$LOG_FILE"
}

find_binary() {
  abi="$(getprop ro.product.cpu.abi 2>/dev/null)"
  if [ -x "$DATA_DIR/bin/dhcp6na-$abi" ]; then
    echo "$DATA_DIR/bin/dhcp6na-$abi"
  elif [ -x "$DATA_DIR/bin/dhcp6na" ]; then
    echo "$DATA_DIR/bin/dhcp6na"
  else
    echo ""
  fi
}

get_link_local() {
  ip -6 addr show dev "$1" scope link 2>/dev/null | awk '/inet6 fe80:/ && !/tentative/ && !/dadfailed/ {print $2; exit}'
}

is_iface_ready() {
  link_out="$(ip -6 link show dev "$1" 2>/dev/null)"
  echo "$link_out" | grep -qE "LOWER_UP|state UP" || return 1
  [ -n "$(get_link_local "$1")" ] || return 1
  return 0
}

acquire_lock() {
  lock_iface="$1"
  lock_dir="$RUN_DIR/lock_${lock_iface}"
  retries=0
  while ! mkdir "$lock_dir" 2>/dev/null; do
    retries=$((retries + 1))
    if [ "$retries" -ge 60 ]; then
      rm -rf "$lock_dir"
      mkdir "$lock_dir" 2>/dev/null || return 1
      break
    fi
    sleep 0.1 2>/dev/null || sleep 1
  done
  LOCK_IFACE="$lock_iface"
  return 0
}

release_lock() {
  rmdir "$RUN_DIR/lock_${1}" 2>/dev/null
  [ "$LOCK_IFACE" = "$1" ] && LOCK_IFACE=""
}

stop_iface() {
  st_iface="$1"
  st_pid_file="$RUN_DIR/dhcp6na_${st_iface}.pid"
  st_ll_file="$RUN_DIR/ll_${st_iface}"
  if [ -f "$st_pid_file" ]; then
    st_pid="$(cat "$st_pid_file" 2>/dev/null)"
    if is_dhcp6na_pid "$st_pid"; then
      log_info "Stopping dhcp6na on $st_iface (PID $st_pid)"
      kill "$st_pid" 2>/dev/null
      wait_i=0
      while [ "$wait_i" -lt 30 ] && is_dhcp6na_pid "$st_pid"; do
        sleep 0.1 2>/dev/null || sleep 1
        wait_i=$((wait_i + 1))
      done
      if is_dhcp6na_pid "$st_pid"; then
        log_info "Force killing dhcp6na on $st_iface (PID $st_pid)"
        kill -9 "$st_pid" 2>/dev/null
        sleep 0.1 2>/dev/null || sleep 1
      fi
    fi
    rm -f "$st_pid_file"
  fi
  rm -f "$st_ll_file"
}

start_iface() {
  si_iface="$1"
  pid_file="$RUN_DIR/dhcp6na_${si_iface}.pid"
  ll_file="$RUN_DIR/ll_${si_iface}"
  cur_ll="$(get_link_local "$si_iface")"

  if [ -f "$pid_file" ]; then
    existing_pid="$(cat "$pid_file" 2>/dev/null)"
    if is_dhcp6na_pid "$existing_pid"; then
      old_ll="$(cat "$ll_file" 2>/dev/null)"
      if [ -n "$cur_ll" ] && [ "$cur_ll" = "$old_ll" ]; then
        return 0
      fi
      log_info "Link-local changed on $si_iface ($old_ll -> $cur_ll), restarting dhcp6na"
      stop_iface "$si_iface"
    else
      rm -f "$pid_file" "$ll_file"
    fi
  fi

  bin="$(find_binary)"
  if [ -z "$bin" ]; then
    log_info "Error: dhcp6na binary not found in $DATA_DIR/bin/"
    return 1
  fi

  extra_flags=""
  [ "${MODE:-raw}" = "raw" ] && extra_flags="$extra_flags -R"
  [ "${VERBOSE:-0}" = "1" ] && extra_flags="$extra_flags -v"

  log_info "Starting dhcp6na on $si_iface (mode=${MODE:-raw})"
  # shellcheck disable=SC2086
  "$bin" -i "$si_iface" -d "$DUID_FILE" -s "$HOOK_SCRIPT" -p "$pid_file" -l "$LOG_FILE" $extra_flags >/dev/null 2>&1 &
  child_pid=$!
  if kill -0 "$child_pid" 2>/dev/null; then
    if [ ! -f "$pid_file" ]; then
      tmp_pid="${pid_file}.tmp.$$"
      echo "$child_pid" > "$tmp_pid" && mv -f "$tmp_pid" "$pid_file"
    fi
    [ -n "$cur_ll" ] && echo "$cur_ll" > "$ll_file"
  fi
}

check_iface() {
  ck_iface="$1"
  acquire_lock "$ck_iface" || return 1
  if is_iface_ready "$ck_iface"; then
    start_iface "$ck_iface"
  else
    stop_iface "$ck_iface"
  fi
  release_lock "$ck_iface"
}

cleanup_stale() {
  for pf in "$RUN_DIR"/dhcp6na_*.pid; do
    [ -f "$pf" ] || continue
    spid="$(cat "$pf" 2>/dev/null)"
    if ! is_dhcp6na_pid "$spid"; then
      stale_iface="${pf##*/dhcp6na_}"
      stale_iface="${stale_iface%.pid}"
      rm -f "$pf" "$RUN_DIR/ll_${stale_iface}"
    fi
  done
  for ld in "$RUN_DIR"/lock_*; do
    [ -e "$ld" ] || continue
    rm -rf "$ld"
  done
  rm -f "$RUN_DIR"/dhcp6na_*.pid.tmp.* "$RUN_DIR"/duid.tmp.*
}

target_iface="${2:-wlan0}"
case "$1" in
  start)
    acquire_lock "$target_iface" || exit 1
    start_iface "$target_iface"
    release_lock "$target_iface"
    ;;
  stop)
    acquire_lock "$target_iface" || exit 1
    stop_iface "$target_iface"
    release_lock "$target_iface"
    ;;
  check)
    check_iface "$target_iface"
    ;;
  cleanup)
    cleanup_stale
    ;;
  *)
    echo "Usage: $0 {start|stop|check|cleanup} [iface]"
    ;;
esac
