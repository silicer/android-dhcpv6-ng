#!/system/bin/sh
# action.sh - Interactive diagnostic button for Magisk 28+ / KernelSU / APatch

DATA_DIR="/data/adb/dhcpv6_ng"
CTL="$DATA_DIR/scripts/dhcp6_ctl.sh"
STATUS_FILE="$DATA_DIR/run/status.json"
LOG_FILE="$DATA_DIR/run/dhcp6.log"

echo "=== DHCPv6 Client NG Status ==="
echo "Android SDK: $(getprop ro.build.version.sdk) (Release $(getprop ro.build.version.release))"
echo "ABI: $(getprop ro.product.cpu.abi)"
echo ""

if [ -x "$CTL" ]; then
  if "$CTL" status >/dev/null 2>&1; then
    "$CTL" refresh >/dev/null 2>&1
    echo "Daemon: $("$CTL" status)"
  else
    echo "Daemon: STOPPED (attempting start...)"
    "$CTL" start >/dev/null 2>&1
    sleep 1
    echo "Daemon: $("$CTL" status || echo 'STILL STOPPED')"
  fi
else
  echo "Daemon: CTL script missing ($CTL)"
fi
echo ""

echo "--- UDP 546 Port Check ---"
if command -v ss >/dev/null 2>&1; then
  ss -ulnp 2>/dev/null | grep ":546" || echo "(UDP 546 is free)"
elif [ -r /proc/net/udp6 ]; then
  if grep -qi ':0222 ' /proc/net/udp6 2>/dev/null; then
    grep -i ':0222 ' /proc/net/udp6 2>/dev/null
  else
    echo "(UDP 546 is free per /proc/net/udp6)"
  fi
else
  echo "(ss and /proc/net/udp6 unavailable)"
fi
echo ""

if [ -f "$STATUS_FILE" ]; then
  echo "--- Status Snapshot ---"
  awk '
    /"udp546_holder":/ { print "UDP 546 Holder: " $0 }
    /"wake_alarm_supported":/ { print "Wake Alarm: " $0 }
    /"name":/ { print "--- Interface: " $0 }
    /"role":/ || /"network_mode":/ || /"state":/ || /"ssid":/ || /"addr":/ || /"vlft_rem_sec":/ {
      gsub(/^[[:space:]]+/, "", $0)
      print "  " $0
    }
  ' "$STATUS_FILE"
  echo ""
fi

if [ -f "$LOG_FILE" ]; then
  echo "--- Recent Logs (last 15 lines) ---"
  tail -n 15 "$LOG_FILE"
fi
