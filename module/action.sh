#!/system/bin/sh
# action.sh - Interactive diagnostic button for Magisk 28+ / KernelSU / APatch

DATA_DIR="/data/adb/dhcpv6_ng"
MANAGER="$DATA_DIR/scripts/dhcp6_manager.sh"
LOG_FILE="$DATA_DIR/run/dhcp6.log"

[ -f "$DATA_DIR/dhcp6.conf" ] && . "$DATA_DIR/dhcp6.conf"

is_dhcp6na_pid() {
  chk_pid="$1"
  case "$chk_pid" in
    ""|*[!0-9]*) return 1 ;;
  esac
  kill -0 "$chk_pid" 2>/dev/null || return 1
  [ -r "/proc/$chk_pid/comm" ] || return 1
  grep -q '^dhcp6na' "/proc/$chk_pid/comm" 2>/dev/null
}

echo "=== DHCPv6 Client NG Status ==="
echo "Android SDK: $(getprop ro.build.version.sdk) (Release $(getprop ro.build.version.release))"
echo "ABI: $(getprop ro.product.cpu.abi)"
echo ""

echo "--- UDP 546 Port Check ---"
if command -v ss >/dev/null 2>&1; then
  ss -ulnp 2>/dev/null | grep ":546" || echo "(UDP 546 is free)"
elif [ -r /proc/net/udp6 ]; then
  if grep -qi ':0222 ' /proc/net/udp6 2>/dev/null; then
    echo "UDP 546 (0x0222) is bound in /proc/net/udp6:"
    grep -i ':0222 ' /proc/net/udp6 2>/dev/null
  else
    echo "(UDP 546 is free per /proc/net/udp6)"
  fi
else
  echo "(ss and /proc/net/udp6 unavailable; auto AF_PACKET fallback handles conflicts)"
fi
echo ""

for iface in ${INTERFACES:-wlan0}; do
  echo "--- Interface: $iface ---"
  pid_file="$DATA_DIR/run/dhcp6na_${iface}.pid"
  pid="$(cat "$pid_file" 2>/dev/null)"
  if is_dhcp6na_pid "$pid"; then
    echo "Daemon: RUNNING (PID $pid)"
  else
    echo "Daemon: STOPPED (attempting start/check...)"
    "$MANAGER" check "$iface"
    pid="$(cat "$pid_file" 2>/dev/null)"
    if is_dhcp6na_pid "$pid"; then
      echo "Daemon: STARTED (PID $pid)"
    else
      echo "Daemon: STILL STOPPED"
    fi
  fi
  ip -6 addr show dev "$iface" scope global 2>/dev/null || echo "(no global IPv6 address)"
  echo ""
done

if [ -f "$LOG_FILE" ]; then
  echo "--- Recent Logs (last 15 lines) ---"
  tail -n 15 "$LOG_FILE"
fi
