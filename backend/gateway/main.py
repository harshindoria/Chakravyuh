"""Gateway process: SOC API + canary + Gatekeeper catch-all (registered LAST)."""
import logging
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import canary, db, gatekeeper, soc_api
from .closer import rules
from .detective import analyzer
from .auth import SocAuth
from .config import ROOT_DIR, settings

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("chakravyuh.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    if not settings.SOC_TOKEN and not settings.DEMO_MODE:
        log.warning("SOC_TOKEN is empty: the dashboard API is open to anyone who can reach this server!")
    if settings.TRUSTED_IPS and settings.DEMO_MODE:
        log.warning("TRUSTED_IPS is set while DEMO_MODE=true: anyone can claim a trusted IP via X-Demo-Client-IP. "
                    "Use DEMO_MODE=false in production.")
    log.info("LLM provider=%s, features using it=%s, cap=%d calls/min", settings.effective_llm_provider,
             settings.llm_features or "none", settings.LLM_MAX_CALLS_PER_MIN)
    rules.load_applied()  # applied rules are enforced from memory
    if gatekeeper.http_client is None:
        gatekeeper.http_client = httpx.AsyncClient(timeout=10.0, follow_redirects=False)
    yield
    await gatekeeper.http_client.aclose()
    gatekeeper.http_client = None


class SocOnlyCORS:
    """Apply CORS (for the dashboard origin) to /_soc/* only."""

    def __init__(self, app):
        self.app = app
        self.cors = CORSMiddleware(app, allow_origins=[settings.DASHBOARD_ORIGIN], allow_methods=["*"],
                                   allow_headers=["*"])

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path", "").startswith("/_soc/"):
            return await self.cors(scope, receive, send)
        return await self.app(scope, receive, send)


canary.on_hit_callbacks.append(analyzer.schedule)  # canary hit → re-score session

app = FastAPI(title="AI Chakravyuh Gateway", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SocAuth)
app.add_middleware(SocOnlyCORS)  # outermost: answers CORS preflights before auth
app.include_router(soc_api.router)

DASHBOARD_DIST = ROOT_DIR / "dashboard" / "dist"
if DASHBOARD_DIST.is_dir():  # built dashboard served by the gateway itself (public deployments)
    @app.get("/_soc/ui", include_in_schema=False)
    async def _ui_slash():
        return RedirectResponse("/_soc/ui/")

    app.mount("/_soc/ui", StaticFiles(directory=str(DASHBOARD_DIST), html=True), name="dashboard")
app.include_router(canary.router)
app.include_router(gatekeeper.router)  # catch-all MUST be last


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    """Never leak a stack trace. Portal-styled page (identical for real/diverted users, so no tells)."""
    log.exception("unhandled error on %s %s: %s", request.method, request.url.path, exc)
    if request.url.path.startswith("/_soc/"):
        return JSONResponse({"ok": False, "error": "internal error"}, status_code=500)
    try:
        from backend.real_app.layout import render_layout
        body = render_layout("Error", "<div class='card'><h1>500 — Internal server error</h1>"
                             "<p>Something went wrong. Please try again later.</p></div>", None)
    except Exception:
        body = "<h1>500 — Internal server error</h1>"
    return HTMLResponse(body, status_code=500)
