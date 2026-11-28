#!/usr/bin/env bash
# Puts AI Chakravyuh on the public internet from this laptop through a free Cloudflare quick tunnel.
#  • real app on 127.0.0.1:8001 and gateway on 127.0.0.1:8000: only the tunnel can reach them
#  • public-safe settings for this run: DEMO_MODE=false, SOC token required, real visitor IPs (CF-Connecting-IP)
#  • dashboard served by the gateway at <public-url>/_soc/ui/
# Ctrl-C stops everything. Needs: brew install cloudflared
cd "$(dirname "$0")"
PY=.venv/bin/python
command -v cloudflared >/dev/null || { echo "cloudflared is missing. Install it once:  brew install cloudflared"; exit 1; }
[ -x "$PY" ] || { echo "Missing .venv — see README §1 (Install)."; exit 1; }
for port in 8001 8000; do
  if lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1; then
    echo "Port $port is busy (is ./run_all.sh still running?). Stop it first:  lsof -ti tcp:$port | xargs kill"; exit 1
  fi
done
[ -f .env ] || cp .env.example .env
[ -f real.db ] || $PY -m backend.real_app.seed

# SOC token (dashboard password): create one in .env if missing
TOKEN=$($PY -c "from backend.gateway.config import settings; print(settings.SOC_TOKEN)")
if [ -z "$TOKEN" ]; then
  TOKEN=$($PY -c "import secrets; print(secrets.token_urlsafe(12))")
  if grep -q '^SOC_TOKEN=' .env; then sed -i '' "s|^SOC_TOKEN=.*|SOC_TOKEN=$TOKEN|" .env; else echo "SOC_TOKEN=$TOKEN" >> .env; fi
  echo "Created a SOC token in .env"
fi

echo "Building the dashboard…"
(cd dashboard && npx vite build >/dev/null 2>&1) || { echo "Dashboard build failed: cd dashboard && npx vite build"; exit 1; }

LOG=$(mktemp -t chakra-tunnel)
rm -f .public_url
trap 'echo; echo "stopping…"; rm -f .public_url; kill 0' EXIT INT TERM

export DEMO_MODE=false ALLOW_DEMO_TOOLS=true CLIENT_IP_HEADER=cf-connecting-ip CANARY_BASE_URL=auto
$PY -m uvicorn backend.real_app.main:app --host 127.0.0.1 --port 8001 --log-level warning &
$PY -m uvicorn backend.gateway.main:app --host 127.0.0.1 --port 8000 &
cloudflared tunnel --no-autoupdate --url http://127.0.0.1:8000 >"$LOG" 2>&1 &

URL=""
for i in $(seq 1 60); do
  URL=$(grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' "$LOG" | head -1)
  [ -n "$URL" ] && break
  sleep 1
done
[ -n "$URL" ] || { echo "Tunnel did not start. Log: $LOG"; exit 1; }
echo "$URL" > .public_url
sed -i '' "s|^PUBLIC_BASE_URL=.*|PUBLIC_BASE_URL=$URL|" .env 2>/dev/null; grep -q '^PUBLIC_BASE_URL=' .env || echo "PUBLIC_BASE_URL=$URL" >> .env

echo ""
echo "  ================= AI CHAKRAVYUH IS PUBLIC ================="
echo "  Website (share with anyone):  $URL"
echo "  War-Room dashboard:           $URL/_soc/ui/"
echo "  Dashboard password (token):   $TOKEN"
echo "  Simulators:  .venv/bin/python simulator/preflight.py --target public"
echo "               .venv/bin/python simulator/attack.py --target public"
echo "  (the DNS name can take ~30 s to work everywhere)"
echo "  ==========================================================="
wait
