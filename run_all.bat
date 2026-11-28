@echo off
REM Starts the real app (:8001), the gateway (:8000) and the dashboard (:5173) in separate windows.
cd /d %~dp0
if not exist .env copy .env.example .env
if not exist real.db .venv\Scripts\python -m backend.real_app.seed
start "real-app :8001" .venv\Scripts\python -m uvicorn backend.real_app.main:app --port 8001
start "gateway :8000" .venv\Scripts\python -m uvicorn backend.gateway.main:app --port 8000
start "dashboard :5173" cmd /k "cd dashboard && npm run dev"
echo Real portal: http://localhost:8000   Dashboard: http://localhost:5173
