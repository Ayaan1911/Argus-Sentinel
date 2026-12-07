#!/bin/sh
# Egress firewall for the scanner worker (audit AS-3, DNS rebinding).
#
# The worker joins THIS container's network namespace (network_mode: service:)
# and holds only NET_RAW, so it cannot change these rules. They apply to every
# address the worker connects to, however a name resolved, so a hostile DNS
# answer pointing at metadata, loopback, a private range or the Docker gateway
# is refused no matter which scanner asked.
#
#   - loopback, link-local, private, CGNAT, metadata, multicast, reserved and
#     every connected Docker subnet (and its gateway): REJECTed;
#   - except the services in EGRESS_ALLOW ("name:port" or "name:*"), resolved
#     here and refreshed every EGRESS_REFRESH seconds;
#   - everything else (the public internet) and Docker's DNS: allowed.
#
# The whole filter table is replaced atomically on every refresh. The very first
# thing this script does, before it resolves any name, is load a closed table
# (policy DROP for IPv4 and IPv6 in all three chains, nothing allowed out but the
# resolver on loopback), and it stays that way, retrying, for as long as the real
# rules cannot be built. So a worker that shares this namespace while the guard is
# unhealthy has no network. The last rule of the egress chain carries the comment
# "argus-egress-ready"; egress-check (the healthcheck) looks for it, the policy and
# the full block list. Between the container's creation and this script's first
# line the namespace has Docker's default (open) policy; the worker's own startup
# self-test (backend/app/egress_selftest.py) covers that gap.
set -eu

ALLOW="${EGRESS_ALLOW:?EGRESS_ALLOW is required}"
REFRESH="${EGRESS_REFRESH:-10}"
BLOCKED=/etc/egress-guard/blocked.txt
STATE=/run/egress-guard.state
READY="argus-egress-ready"

log() { echo "egress-guard: $*" >&2; }  # stderr: stdout is captured by $(ruleset)
# The block list for family $1 (4 or 6): IPv6 entries are the ones with a colon.
cidrs() {
  if [ "$1" = 4 ]; then grep -v '^#' "$BLOCKED" | grep -v : || true
  else grep -v '^#' "$BLOCKED" | grep : || true; fi
}

# Addresses a name resolves to in one family: 4 or 6.
resolve() {
  if [ "$2" = 4 ]; then getent ahostsv4 "$1" 2>/dev/null | awk '{print $1}' | sort -u
  else getent ahostsv6 "$1" 2>/dev/null | awk '{print $1}' | grep -vi '^::ffff:' | sort -u || true; fi
}

# Connected subnets and their gateways, which are never reachable (the gateway
# answers for the host). $1 = 4 or 6.
local_nets() {
  if [ "$1" = 4 ]; then
    ip -4 route show | awk '$1 ~ /\//{print $1}'
    ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="via") print $(i+1)"/32"}'
  else
    ip -6 route show | awk '$1 ~ /\// && $1 !~ /^fe80/ && $1 != "default"{print $1}'
    ip -6 route show default | awk '{for(i=1;i<NF;i++) if($i=="via") print $(i+1)"/128"}'
  fi
}

# The closed table for family $1: policy DROP everywhere, replies and loopback in,
# and (IPv4) only Docker's embedded resolver out so this script can resolve names.
closed() {
  echo "*filter"
  echo ":INPUT DROP [0:0]"; echo ":FORWARD DROP [0:0]"; echo ":OUTPUT DROP [0:0]"
  echo "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
  echo "-A INPUT -i lo -j ACCEPT"
  if [ "$1" = 4 ]; then
    echo "-A OUTPUT -o lo -d 127.0.0.11 -j ACCEPT"
    echo "-A OUTPUT -o lo -s 127.0.0.11 -j ACCEPT"   # the resolver's answers
  fi
  echo "COMMIT"
}

# Print the iptables-restore script for family $1. Fails (non-zero) if an
# allowed name does not resolve, so a refresh keeps the previous rules.
ruleset() {
  fam=$1
  echo "*filter"
  echo ":INPUT DROP [0:0]"; echo ":FORWARD DROP [0:0]"; echo ":OUTPUT DROP [0:0]"; echo ":EGRESS - [0:0]"
  echo "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
  echo "-A INPUT -i lo -j ACCEPT"
  echo "-A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
  if [ "$fam" = 4 ]; then
    echo "-A OUTPUT -o lo -d 127.0.0.11 -j ACCEPT"   # Docker's embedded DNS
  else
    # Neighbour discovery only (types 133-136); everything else link-local is blocked below.
    for t in 133 134 135 136; do echo "-A OUTPUT -p icmpv6 --icmpv6-type $t -j ACCEPT"; done
    for t in 134 135 136; do echo "-A INPUT -p icmpv6 --icmpv6-type $t -j ACCEPT"; done
  fi
  echo "-A OUTPUT -j EGRESS"
  for entry in $ALLOW; do
    name=${entry%:*}; port=${entry##*:}
    ips=$(resolve "$name" "$fam")
    [ "$fam" = 4 ] && [ -z "$ips" ] && { log "cannot resolve $name"; return 1; }
    for ip in $ips; do
      if [ "$port" = "*" ]; then echo "-A EGRESS -d $ip -j ACCEPT"
      else echo "-A EGRESS -d $ip -p tcp --dport $port -j ACCEPT"; fi
    done
  done
  { local_nets "$fam"; cidrs "$fam"; } | sort -u | while read -r net; do
    [ -n "$net" ] && echo "-A EGRESS -d $net -j REJECT"
  done
  echo "-A EGRESS -m comment --comment $READY -j ACCEPT"
  echo "COMMIT"
}

apply() {
  new4=$(ruleset 4) || return 1
  [ "$V6" = on ] && { new6=$(ruleset 6) || return 1; }
  printf '%s\n' "$new4" | iptables-restore
  [ "$V6" = on ] && printf '%s\n' "$new6" | ip6tables-restore
  return 0
}

# First action: close IPv4 completely. If this fails there is nothing safe to do.
closed 4 | iptables-restore || { echo "egress-guard: cannot load the closed IPv4 table" >&2; exit 1; }

# IPv6 rules are always loaded (::1 and the IPv6 metadata and ULA ranges are
# blocked even when Docker gave the namespace no IPv6 address). They are only
# skipped if ip6tables cannot run here AND the namespace has no IPv6 address
# besides loopback, so nothing can use IPv6 anyway; with an address, we fail closed.
V6=on
if ! ip6tables -S >/dev/null 2>&1 && ! grep -qv ' lo$' /proc/net/if_inet6 2>/dev/null; then
  V6=off
  log "ip6tables is unavailable and the namespace has no IPv6 address besides loopback; IPv6 rules skipped"
fi
echo "v6=$V6" > "$STATE"

# Close IPv6 (decided above) before anything else can happen.
[ "$V6" = on ] && { closed 6 | ip6tables-restore || { log "cannot load the closed IPv6 table"; exit 1; }; }

# Stay closed (and unhealthy) until the real rules load; never open on failure.
tries=0
until apply; do
  tries=$((tries + 1))
  [ $((tries % 30)) -eq 0 ] && log "still cannot load the rules after $tries tries; staying closed (the worker will not start)"
  sleep 1
done
log "rules loaded (ipv6=$V6); allowed: $ALLOW; refreshing every ${REFRESH}s"

while sleep "$REFRESH"; do
  apply || log "refresh failed; keeping the previous rules"
done
