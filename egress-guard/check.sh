#!/bin/sh
# Healthcheck: succeeds only while the rules are loaded and complete.
set -eu
BLOCKED=/etc/egress-guard/blocked.txt
want4=$(grep -v '^#' "$BLOCKED" | grep -vc :)
want6=$(grep -v '^#' "$BLOCKED" | grep -c :)
check() {  # $1 = iptables | ip6tables, $2 = minimum REJECT rules
  "$1" -S OUTPUT | grep -qx -- '-P OUTPUT DROP'
  "$1" -S EGRESS | grep -q argus-egress-ready
  [ "$("$1" -S EGRESS | grep -c -- '-j REJECT')" -ge "$2" ]
}
check iptables "$want4"
grep -qx 'v6=off' /run/egress-guard.state || check ip6tables "$want6"
