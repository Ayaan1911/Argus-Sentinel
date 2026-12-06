#!/bin/sh
set -eu

alembic upgrade head
# UVICORN_ARGS is empty by default; docker-compose.dev.yml sets --reload.
exec uvicorn app.main:app --host 0.0.0.0 --port 8000 ${UVICORN_ARGS:-}
