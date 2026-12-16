#!/system/bin/sh
# dhcp6_hook.sh - Invoked by dhcp6na on bound/renew/rebind/expire/release

DATA_DIR="/data/adb/dhcpv6_ng"
LOG_FILE="$DATA_DIR/run/dhcp6.log"
[ -f "$DATA_DIR/dhcp6.conf" ] && . "$DATA_DIR/dhcp6.conf"

log_hook() {
  echo "$(date '+%Y-%m-%d %H:%M:%S') [hook] $1" >> "$LOG_FILE"
}

find_android_table() {
  iface="$1"
  tbl=""
  # 1) Prefer rt_tables mapping if present (AOSP RouteController uses tables >= 1000)
  if [ -f /data/misc/net/rt_tables ]; then
    tbl="$(awk -v dev="$iface" '$2 == dev && $1 ~ /^[0-9]+$/ && ($1 + 0) >= 1000 {print $1; exit}' /data/misc/net/rt_tables 2>/dev/null)"
  fi
  # 2) Check active IPv6 routes on the interface (table may be numeric >= 1000 or mapped to dev name)
  if [ -z "$tbl" ]; then
    tbl="$(ip -6 route show table all dev "$iface" 2>/dev/null | awk -v dev="$iface" '{
      for (i = 1; i < NF; i++) {
        if ($i == "table") {
          t = $(i + 1)
          if ((t ~ /^[0-9]+$/ && (t + 0) >= 1000) || t == dev) {
            print t
            exit
          }
        }
      }
    }')"
  fi
  # 3) Fallback: exact field matching in ip -6 rule show
  if [ -z "$tbl" ]; then
    tbl="$(ip -6 rule show 2>/dev/null | awk -v dev="$iface" '{
      matched = 0
      for (i = 1; i < NF; i++) {
        if (($i == "oif" || $i == "iif") && $(i + 1) == dev) matched = 1
      }
      if (matched) {
        for (i = 1; i < NF; i++) {
          if ($i == "lookup") {
            t = $(i + 1)
            if ((t ~ /^[0-9]+$/ && (t + 0) >= 1000) || t == dev) {
              print t
              exit
            }
          }
        }
      }
    }')"
  fi
  echo "$tbl"
}

sync_routes() {
  iface="$1"
  [ "${SYNC_ANDROID_ROUTE:-1}" = "1" ] || return 0

  tbl="$(find_android_table "$iface")"
  [ -n "$tbl" ] || return 0

  # Ensure default route exists in the interface's Android policy table
  if ! ip -6 route show table "$tbl" dev "$iface" 2>/dev/null | grep -q "^default "; then
    gw="$(ip -6 route show table main dev "$iface" 2>/dev/null | awk '/^default via / {print $3; exit}')"
    if [ -z "$gw" ]; then
      # Fallback: look for reachable/stale router neighbor from RA (ignore FAILED/INCOMPLETE)
      gw="$(ip -6 neigh show dev "$iface" 2>/dev/null | awk '/router/ && !/FAILED/ && !/INCOMPLETE/ {print $1; exit}')"
    fi
    if [ -n "$gw" ]; then
      if ip -6 route replace default via "$gw" dev "$iface" table "$tbl" 2>/dev/null; then
        log_hook "Added default route via $gw to Android table $tbl ($iface)"
      else
        log_hook "Warning: failed to add default route via $gw to table $tbl ($iface)"
      fi
    fi
  fi
}

dns_chain_name() {
  sanitized="$(printf '%s' "$1" | tr -c 'A-Za-z0-9_' '_' | cut -c1-16)"
  echo "DHCP6_DNS_${sanitized:-default}"
}

apply_dns_nat() {
  iface="$1"
  dns_list="$2"
  [ "${ENABLE_DNS_NAT:-0}" = "1" ] || return 0
  command -v ip6tables >/dev/null 2>&1 || return 0

  primary_dns="$(echo "$dns_list" | awk '{print $1}')"
  [ -n "$primary_dns" ] || return 0

  case "$primary_dns" in
    fe80:*|FE80:*)
      log_hook "Warning: skipping DNS NAT for link-local DNS [$primary_dns] on $iface"
      return 0
      ;;
  esac

  chain="$(dns_chain_name "$iface")"
  if ! ip6tables -w -t nat -N "$chain" 2>/dev/null; then
    ip6tables -w -t nat -F "$chain" 2>/dev/null || {
      log_hook "Warning: ip6tables NAT unsupported by kernel; skipping DNS NAT"
      return 0
    }
  fi

  ip6tables -w -t nat -C OUTPUT -o "$iface" ! -d ::1/128 -j "$chain" 2>/dev/null || \
    ip6tables -w -t nat -A OUTPUT -o "$iface" ! -d ::1/128 -j "$chain" 2>/dev/null || {
      log_hook "Warning: failed to attach NAT chain $chain for $iface"
      return 0
    }

  if ip6tables -w -t nat -A "$chain" -p udp --dport 53 -j DNAT --to-destination "[$primary_dns]:53" 2>/dev/null && \
     ip6tables -w -t nat -A "$chain" -p tcp --dport 53 -j DNAT --to-destination "[$primary_dns]:53" 2>/dev/null; then
    log_hook "Redirected port 53 on $iface to DHCPv6 DNS [$primary_dns]"
  else
    log_hook "Warning: failed to add DNAT rules for [$primary_dns] on $iface"
  fi
}

clear_dns_nat() {
  iface="$1"
  command -v ip6tables >/dev/null 2>&1 || return 0
  chain="$(dns_chain_name "$iface")"
  while ip6tables -w -t nat -D OUTPUT -o "$iface" ! -d ::1/128 -j "$chain" 2>/dev/null; do :; done
  ip6tables -w -t nat -F "$chain" 2>/dev/null
  ip6tables -w -t nat -X "$chain" 2>/dev/null
}

case "$DHCP6_EVENT" in
  bound|renew|rebind)
    [ -n "$DHCP6_ADDR" ] || exit 0
    vlft="${DHCP6_VLFT:-3600}"
    plft="${DHCP6_PLFT:-1800}"
    if [ "$vlft" = "4294967295" ]; then
      vlft="forever"
      [ "$plft" = "4294967295" ] && plft="forever"
    elif [ "$plft" != "forever" ] && [ "$plft" -gt "$vlft" ] 2>/dev/null; then
      plft="$vlft"
    fi
    if [ -n "$DHCP6_OLD_ADDR" ] && [ "$DHCP6_OLD_ADDR" != "$DHCP6_ADDR" ]; then
      ip -6 addr del "${DHCP6_OLD_ADDR}/128" dev "$DHCP6_IFACE" 2>/dev/null
      log_hook "$DHCP6_EVENT: removed previous ${DHCP6_OLD_ADDR}/128 on $DHCP6_IFACE"
    fi
    if ip -6 addr replace "${DHCP6_ADDR}/128" dev "$DHCP6_IFACE" valid_lft "$vlft" preferred_lft "$plft" 2>/dev/null; then
      log_hook "$DHCP6_EVENT: ${DHCP6_ADDR}/128 on $DHCP6_IFACE (vlft=${vlft}, plft=${plft})"
      sync_routes "$DHCP6_IFACE"
      apply_dns_nat "$DHCP6_IFACE" "$DHCP6_DNS"
    else
      log_hook "Error: failed to configure ${DHCP6_ADDR}/128 on $DHCP6_IFACE"
    fi
    ;;
  expire|release)
    if [ -n "$DHCP6_ADDR" ]; then
      ip -6 addr del "${DHCP6_ADDR}/128" dev "$DHCP6_IFACE" 2>/dev/null
      log_hook "$DHCP6_EVENT: removed ${DHCP6_ADDR}/128 from $DHCP6_IFACE"
    fi
    clear_dns_nat "$DHCP6_IFACE"
    ;;
esac
