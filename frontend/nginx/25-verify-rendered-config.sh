#!/bin/sh
# Runs after the image's envsubst step. That step only logs an error, and nginx
# then starts with no server block at all, when it cannot write the rendered
# config (for example a read-only or root-owned conf.d). Refuse to start
# instead of serving nothing, or serving without the proxy.
set -eu

conf=/etc/nginx/conf.d/default.conf
if ! grep -q '^[[:space:]]*proxy_set_header X-API-Key "[^"][^"]*";' "$conf" 2>/dev/null; then
  echo "ERROR: $conf was not rendered with the API key (is /etc/nginx/conf.d writable by uid 101?)." >&2
  exit 1
fi
