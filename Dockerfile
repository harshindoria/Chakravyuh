# AI Chakravyuh — one container: gateway (public, $PORT) + real vendor portal (internal 127.0.0.1:8001)
# + the War-Room dashboard built and served by the gateway at /_soc/ui/.

# ---- 1) build the dashboard ----
FROM node:22-slim AS ui
WORKDIR /ui
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY dashboard/ ./
RUN npx vite build

# ---- 2) Python runtime ----
FROM python:3.13-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ backend/
COPY simulator/ simulator/
COPY deploy/ deploy/
COPY .env.example .env.example
COPY --from=ui /ui/dist dashboard/dist
# public-safe defaults (override in the hosting dashboard); SOC_TOKEN MUST be set by the host
ENV DEMO_MODE=false ALLOW_DEMO_TOOLS=true CANARY_BASE_URL=auto LLM_PROVIDER=offline \
    MIRAGE_USE_LLM=false DETECTIVE_USE_LLM=true LLM_MAX_CALLS_PER_MIN=4
EXPOSE 8000
CMD ["bash", "deploy/start.sh"]
