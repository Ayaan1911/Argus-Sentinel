#!/bin/sh
# Healthcheck: succeeds only while the rules are loaded and complete: policy DROP,
# the ready marker, and a REJECT rule for every address in blocked.txt and for every
# connected subnet and gateway (the same list egress-guard.sh builds).
set -eu
BLOCKED=/etc/egress-guard/blocked.txt

nets() {  # $1 = 4 | 6: blocked.txt entries and connected subnets, one per line
  if [ "$1" = 4 ]; then
    grep -v '^#' "$BLOCKED" | grep -v : || true
    ip -4 route show | awk '$1 ~ /\//{print $1}'
    ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="via") print $(i+1)"/32"}'
  else
    grep -v '^#' "$BLOCKED" | grep : || true
    ip -6 route show | awk '$1 ~ /\// && $1 !~ /^fe80/ && $1 != "default"{print $1}'
    ip -6 route show default | awk '{for(i=1;i<NF;i++) if($i=="via") print $(i+1)"/128"}'
  fi
}

check() {  # $1 = iptables | ip6tables, $2 = 4 | 6
  "$1" -S OUTPUT | grep -qx -- '-P OUTPUT DROP'
  "$1" -S EGRESS | grep -q argus-egress-ready
  nets "$2" | sort -u | while read -r net; do
    [ -z "$net" ] || "$1" -C EGRESS -d "$net" -j REJECT 2>/dev/null || { echo "missing REJECT for $net" >&2; exit 1; }
  done
}
check iptables 4
grep -qx 'v6=off' /run/egress-guard.state || check ip6tables 6
