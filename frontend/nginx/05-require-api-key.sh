#!/bin/sh
# Runs before the image's envsubst step. The key is pasted into nginx's config,
# so refuse to start without one, and refuse any value that could end the
# directive or add one (quotes, ;, $, spaces, braces, newlines).
set -eu

if [ -z "${API_KEY:-}" ]; then
  echo "ERROR: API_KEY is empty or not set. The frontend proxy adds it to every /api request;" >&2
  echo "       set it in .env (bash scripts/setup.sh creates one)." >&2
  exit 1
fi
case "$API_KEY" in
  *[!A-Za-z0-9._~+/=-]*)
    echo "ERROR: API_KEY contains characters other than letters, digits and . _ ~ + / = -" >&2
    echo "       (it is written into nginx's configuration). Generate one with: openssl rand -hex 32" >&2
    exit 1 ;;
esac
