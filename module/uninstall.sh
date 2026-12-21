#!/system/bin/sh
# uninstall.sh - Cleanly stop daemon, flush NAT rules, restore settings, and remove data

DATA_DIR="/data/adb/dhcpv6_ng"
CTL="$DATA_DIR/scripts/dhcp6_ctl.sh"
DNS_SCRIPT="$DATA_DIR/scripts/dhcp6_dns.sh"
CAPTIVE_BACKUP="$DATA_DIR/run/captive_portal_mode.orig"

if [ -x "$CTL" ]; then
  "$CTL" stop
fi

if [ -x "$DNS_SCRIPT" ]; then
  "$DNS_SCRIPT" clear-all
elif command -v ip6tables >/dev/null 2>&1; then
  for chain in $(ip6tables -w 5 -t nat -S 2>/dev/null | awk '/^-N DHCP6_DNS/ {print $2}'); do
    ip6tables -w 5 -t nat -S OUTPUT 2>/dev/null | awk -v c="$chain" '$1 == "-A" && $2 == "OUTPUT" && $(NF - 1) == "-j" && $NF == c { $1 = "-D"; print }' | while IFS= read -r rule; do
      # shellcheck disable=SC2086
      ip6tables -w 5 -t nat $rule 2>/dev/null
    done
    ip6tables -w 5 -t nat -F "$chain" 2>/dev/null
    ip6tables -w 5 -t nat -X "$chain" 2>/dev/null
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
