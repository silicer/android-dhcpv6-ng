#!/system/bin/sh
# uninstall.sh - Cleanly stop daemons, flush NAT rules, restore settings, and remove data

DATA_DIR="/data/adb/dhcpv6_ng"
MONITOR_PID_FILE="$DATA_DIR/run/monitor.pid"
CAPTIVE_BACKUP="$DATA_DIR/run/captive_portal_mode.orig"

if [ -f "$MONITOR_PID_FILE" ]; then
  mpid="$(cat "$MONITOR_PID_FILE" 2>/dev/null)"
  case "$mpid" in
    ""|*[!0-9]*) ;;
    *)
      if grep -q '^ip' "/proc/$mpid/comm" 2>/dev/null; then
        kill "$mpid" 2>/dev/null
      fi
      ;;
  esac
fi

for pid_file in "$DATA_DIR/run"/dhcp6na_*.pid; do
  [ -f "$pid_file" ] || continue
  pid="$(cat "$pid_file" 2>/dev/null)"
  case "$pid" in
    ""|*[!0-9]*) continue ;;
  esac
  if kill -0 "$pid" 2>/dev/null && grep -q '^dhcp6na' "/proc/$pid/comm" 2>/dev/null; then
    kill "$pid" 2>/dev/null
    wait_i=0
    while [ "$wait_i" -lt 30 ] && kill -0 "$pid" 2>/dev/null && grep -q '^dhcp6na' "/proc/$pid/comm" 2>/dev/null; do
      sleep 0.1 2>/dev/null || sleep 1
      wait_i=$((wait_i + 1))
    done
    if kill -0 "$pid" 2>/dev/null && grep -q '^dhcp6na' "/proc/$pid/comm" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null
    fi
  fi
done

# Clean up all DHCP6_DNS* chains and OUTPUT jumps if created
if command -v ip6tables >/dev/null 2>&1; then
  for chain in $(ip6tables -w -t nat -S 2>/dev/null | awk '/^-N DHCP6_DNS/ {print $2}'); do
    ip6tables -w -t nat -S OUTPUT 2>/dev/null | awk -v c="$chain" '$1 == "-A" && $2 == "OUTPUT" && $(NF - 1) == "-j" && $NF == c { $1 = "-D"; print }' | while IFS= read -r rule; do
      # shellcheck disable=SC2086
      ip6tables -w -t nat $rule 2>/dev/null
    done
    ip6tables -w -t nat -F "$chain" 2>/dev/null
    ip6tables -w -t nat -X "$chain" 2>/dev/null
  done
fi

if [ -f "$CAPTIVE_BACKUP" ]; then
  orig_mode="$(cat "$CAPTIVE_BACKUP" 2>/dev/null)"
  if [ -n "$orig_mode" ] && [ "$orig_mode" != "null" ]; then
    settings put global captive_portal_mode "$orig_mode" 2>/dev/null
  else
    settings delete global captive_portal_mode 2>/dev/null
  fi
fi

rm -rf "$DATA_DIR"
