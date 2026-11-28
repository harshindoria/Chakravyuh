#!/usr/bin/env bash
# Starts the real app (:8001), the gateway (:8000) and the dashboard (:5173). Ctrl-C stops all three.
cd "$(dirname "$0")"
PY=.venv/bin/python
[ -x "$PY" ] || { echo "Missing .venv — see README §1 (Install)."; exit 1; }
[ -d dashboard/node_modules ] || { echo "Missing dashboard/node_modules — run: cd dashboard && npm install"; exit 1; }
for port in 8001 8000 5173; do
  if lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1; then
    echo "Port $port is already in use (an old run?). Stop it first:  lsof -ti tcp:$port | xargs kill"
    exit 1
  fi
done
[ -f .env ] || cp .env.example .env
[ -f real.db ] || $PY -m backend.real_app.seed
trap 'echo; echo "stopping…"; kill 0' EXIT INT TERM
$PY -m uvicorn backend.real_app.main:app --port 8001 --log-level warning &
$PY -m uvicorn backend.gateway.main:app --port 8000 &
(cd dashboard && npm run dev -- --strictPort) &
for i in $(seq 1 40); do curl -s -o /dev/null localhost:8000/_soc/health && curl -s -o /dev/null localhost:5173 && break; sleep 0.5; done
echo ""
echo "  Gateway health: $(curl -s localhost:8000/_soc/health)"
echo "  Real portal (behind gateway): http://localhost:8000"
echo "  War-Room dashboard:           http://localhost:5173"
echo "  Before presenting:  .venv/bin/python simulator/preflight.py"
[ "$(uname)" = "Darwin" ] && open http://localhost:5173
wait
