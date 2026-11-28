#!/usr/bin/env bash
# Container / cloud entrypoint: real app on 127.0.0.1 (never public) + gateway on $PORT (public).
set -e
cd "$(dirname "$0")/.."
PY=${PYTHON:-python}
REAL_APP_PORT=${REAL_APP_PORT:-8001}
export REAL_APP_URL=${REAL_APP_URL:-http://127.0.0.1:$REAL_APP_PORT}
[ -f real.db ] || $PY -m backend.real_app.seed
$PY -m uvicorn backend.real_app.main:app --host 127.0.0.1 --port "$REAL_APP_PORT" --log-level warning &
for i in $(seq 1 40); do $PY -c "import urllib.request;urllib.request.urlopen('$REAL_APP_URL/health')" 2>/dev/null && break; sleep 0.25; done
exec $PY -m uvicorn backend.gateway.main:app --host 0.0.0.0 --port "${PORT:-8000}"
