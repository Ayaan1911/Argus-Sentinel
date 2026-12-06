#!/usr/bin/env bash
# One-time local dev setup: creates .env from .env.example (if not already
# present) with a random API_KEY, SECRET_KEY, POSTGRES_PASSWORD and
# REDIS_PASSWORD filled in, so
# `docker compose up --build -d` works immediately afterward. The key stays
# server-side: the frontend dev server reads API_KEY from this .env at
# runtime and adds it to proxied /api requests (frontend/vite.config.js).
#
# Usage: bash scripts/setup.sh
set -euo pipefail

cd "$(dirname "$0")/.."

gen_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    python3 -c "import secrets; print(secrets.token_hex(32))"
  fi
}

if [ -f .env ]; then
  echo ".env already exists — leaving it untouched."
else
  cp .env.example .env
  api_key="$(gen_secret)"
  secret_key="$(gen_secret)"
  # -i.bak (not bare -i) works identically on both GNU sed (Linux) and
  # BSD/macOS sed, which otherwise disagree about -i's argument handling.
  sed -i.bak "s/^API_KEY=.*/API_KEY=${api_key}/" .env && rm -f .env.bak
  sed -i.bak "s/^SECRET_KEY=.*/SECRET_KEY=${secret_key}/" .env && rm -f .env.bak
  sed -i.bak "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(gen_secret)/" .env && rm -f .env.bak
  sed -i.bak "s/^REDIS_PASSWORD=.*/REDIS_PASSWORD=$(gen_secret)/" .env && rm -f .env.bak
  echo "Created .env with a generated API_KEY, SECRET_KEY, POSTGRES_PASSWORD and REDIS_PASSWORD."
fi

# An .env from an older version has no service passwords, and an existing
# Postgres volume keeps the password it was created with, so this script does
# not guess: it points at the upgrade steps instead.
for var in POSTGRES_PASSWORD REDIS_PASSWORD; do
  if ! grep -Eq "^${var}=.{32,}" .env; then
    echo "WARNING: ${var} is missing or too short in .env. See \"Upgrading\" in README.md." >&2
  fi
done

echo
echo "Setup complete. Your API key (only needed if you're calling the API directly, e.g. with curl):"
grep '^API_KEY=' .env
echo
echo "Next: docker compose up --build -d"
