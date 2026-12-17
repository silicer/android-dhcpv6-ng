#!/system/bin/sh
# service.sh - Boot-time launcher for unified zero-polling dhcp6na daemon

MODDIR="${0%/*}"
DATA_DIR="/data/adb/dhcpv6_ng"
CTL="$DATA_DIR/scripts/dhcp6_ctl.sh"

# Wait for Android boot completion and netd readiness
until [ "$(getprop sys.boot_completed)" = "1" ]; do
  sleep 2
done
sleep 2

[ -x "$CTL" ] || exit 0

"$CTL" cleanup
"$CTL" start "$MODDIR"
