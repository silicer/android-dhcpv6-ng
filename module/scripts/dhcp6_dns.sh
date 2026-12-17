#!/system/bin/sh
# dhcp6_dns.sh - Per-interface ip6tables port 53 NAT helper for dhcp6na

DATA_DIR="/data/adb/dhcpv6_ng"
LOG_FILE="$DATA_DIR/run/dhcp6.log"

log_dns() {
  echo "$(date '+%Y-%m-%d %H:%M:%S') [dns] $1" >> "$LOG_FILE"
}

dns_chain_name() {
  sanitized="$(printf '%s' "$1" | tr -c 'A-Za-z0-9_' '_' | cut -c1-16)"
  echo "DHCP6_DNS_${sanitized:-default}"
}

cmd_apply() {
  iface="$1"
  dns_ip="$2"
  [ -n "$iface" ] && [ -n "$dns_ip" ] || return 1
  if ! command -v ip6tables >/dev/null 2>&1; then
    log_dns "Warning: ip6tables unavailable; skipping DNS NAT on $iface"
    return 1
  fi

  case "$dns_ip" in
    fe80:*|FE80:*)
      log_dns "Warning: skipping DNS NAT for link-local DNS [$dns_ip] on $iface"
      return 1
      ;;
  esac

  chain="$(dns_chain_name "$iface")"
  if ! ip6tables -w 5 -t nat -N "$chain" 2>/dev/null; then
    ip6tables -w 5 -t nat -F "$chain" 2>/dev/null || {
      log_dns "Warning: ip6tables NAT unsupported by kernel; skipping DNS NAT"
      return 1
    }
  fi
  ip6tables -w 5 -t nat -F "$chain" 2>/dev/null

  ip6tables -w 5 -t nat -C OUTPUT -o "$iface" ! -d ::1/128 -j "$chain" 2>/dev/null || \
    ip6tables -w 5 -t nat -A OUTPUT -o "$iface" ! -d ::1/128 -j "$chain" 2>/dev/null || {
      log_dns "Warning: failed to attach NAT chain $chain for $iface"
      ip6tables -w 5 -t nat -X "$chain" 2>/dev/null
      return 1
    }

  if ip6tables -w 5 -t nat -A "$chain" -p udp --dport 53 -j DNAT --to-destination "[$dns_ip]:53" 2>/dev/null && \
     ip6tables -w 5 -t nat -A "$chain" -p tcp --dport 53 -j DNAT --to-destination "[$dns_ip]:53" 2>/dev/null; then
    log_dns "Redirected port 53 on $iface to DHCPv6 DNS [$dns_ip]"
    return 0
  fi

  log_dns "Warning: failed to add DNAT rules for [$dns_ip] on $iface"
  cmd_clear "$iface"
  return 1
}

cmd_clear() {
  iface="$1"
  [ -n "$iface" ] || return 1
  command -v ip6tables >/dev/null 2>&1 || return 0
  chain="$(dns_chain_name "$iface")"
  while ip6tables -w 5 -t nat -D OUTPUT -o "$iface" ! -d ::1/128 -j "$chain" 2>/dev/null; do :; done
  ip6tables -w 5 -t nat -F "$chain" 2>/dev/null
  ip6tables -w 5 -t nat -X "$chain" 2>/dev/null
}

cmd_clear_all() {
  command -v ip6tables >/dev/null 2>&1 || return 0
  for chain in $(ip6tables -w 5 -t nat -S 2>/dev/null | awk '/^-N DHCP6_DNS/ {print $2}'); do
    ip6tables -w 5 -t nat -S OUTPUT 2>/dev/null | awk -v c="$chain" '$1 == "-A" && $2 == "OUTPUT" && $(NF - 1) == "-j" && $NF == c { $1 = "-D"; print }' | while IFS= read -r rule; do
      # shellcheck disable=SC2086
      ip6tables -w 5 -t nat $rule 2>/dev/null
    done
    ip6tables -w 5 -t nat -F "$chain" 2>/dev/null
    ip6tables -w 5 -t nat -X "$chain" 2>/dev/null
  done
}

case "$1" in
  apply)     cmd_apply "$2" "$3" ;;
  clear)     cmd_clear "$2" ;;
  clear-all) cmd_clear_all ;;
  *)
    echo "Usage: $0 {apply <iface> <dns_ip>|clear <iface>|clear-all}" >&2
    exit 1
    ;;
esac
