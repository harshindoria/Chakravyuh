"""Catch-all Gatekeeper: classify → forward to the real app, or divert to the Mirage."""
import asyncio
import logging
import random

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response

from . import broadcast, classifier, db, sessions
from .config import settings
from .closer import rules
from .detective import analyzer
from .mirage import engine as mirage_engine

log = logging.getLogger("chakravyuh.gatekeeper")
router = APIRouter()

http_client: httpx.AsyncClient | None = None  # created in main.lifespan; replaced by tests

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
    "transfer-encoding", "upgrade", "host", "content-length",
}
DROP_REQ = HOP_BY_HOP | {"x-demo-client-ip", "x-soc-token"}
DROP_RESP = HOP_BY_HOP | {"content-encoding", "server", "date"}  # our own uvicorn adds server/date
METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]


def canary_base(request: Request) -> str:
    """CANARY_BASE_URL, or with 'auto' the public URL this request arrived on (tunnels, cloud hosts)."""
    if settings.CANARY_BASE_URL.strip().lower() != "auto":
        return settings.CANARY_BASE_URL.rstrip("/")
    proto = request.headers.get("x-forwarded-proto", request.url.scheme).split(",")[0].strip()
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    return f"{proto}://{host.split(',')[0].strip()}/c"


def _preview(content: bytes, content_type: str) -> str:
    ct = (content_type or "").lower()
    if any(t in ct for t in ("text", "json", "xml", "javascript", "csv")):
        return content[:1000].decode("utf-8", "replace")
    return f"<binary {ct or 'data'} {len(content)} bytes>"


def _with_cookie(resp: Response, request: Request, s: sessions.Session) -> Response:
    if request.cookies.get(sessions.COOKIE) != s.id:
        resp.set_cookie(sessions.COOKIE, s.id, httponly=True, samesite="lax")
    return resp


async def _log_and_publish(s, method, path, query, body_text, headers, routed_to, cls, status, preview) -> dict:
    ev = db.insert_event(s.id, method, path, query, body_text, headers, routed_to, cls, status, preview)
    await broadcast.publish("event", {"session_id": s.id, "event": ev})
    await broadcast.publish_stats()
    return ev


async def check_rules(ip: str, path: str, query: str, body_text: str, ua: str):
    """Returns the first matching applied rule dict, or None (runs BEFORE classification)."""
    return rules.check(ip, path, query, body_text, ua)


async def divert(request: Request, s: sessions.Session, cls, path: str, query: str, body: bytes, body_text: str) -> Response:
    if sessions.mark_diverted(s):
        await broadcast.publish("session_diverted", {
            "session_id": s.id, "client_ip": s.client_ip, "reasons": cls.reasons,
            "categories": cls.categories, "score": cls.score,
        })
    info = {"method": request.method, "path": path, "query": query, "body_text": body_text,
            "headers": dict(request.headers), "cookies": dict(request.cookies), "canary_base": canary_base(request)}
    try:
        result = await mirage_engine.handle(info, s)
    except Exception as e:  # mirage must never 500
        log.exception("mirage failure: %s", e)
        result = mirage_engine.MirageResponse(status=404, content_type="text/html",
                                              body="<html><body><h1>404 — Page not found</h1></body></html>")
    await asyncio.sleep(random.uniform(0.05, 0.25))  # timing similar to the real app
    if isinstance(result, mirage_engine.FileResult):
        headers = {"Content-Disposition": f'attachment; filename="{result.filename}"'} if result.filename else {}
        resp = Response(result.content, status_code=result.status, media_type=result.media_type, headers=headers)
        status, preview = result.status, _preview(result.content, result.media_type)
        if result.filename:
            preview = f"[file {result.filename}] " + preview
    else:
        resp = Response(result.body, status_code=result.status, media_type=result.content_type)
        for k, v in (result.set_cookie or {}).items():
            resp.set_cookie(k, v, httponly=True, samesite="lax")
        status, preview = result.status, result.body
        if result.content_type == "text/html":
            # store only the visible fragment (inside <main>) so the dashboard preview is readable
            i, j = preview.find("<main>"), preview.find("</main>")
            if i != -1 and j != -1:
                preview = preview[i + 6:j].strip()
    if request.method == "HEAD":
        resp.body = b""
    await _log_and_publish(s, request.method, path, query, body_text, dict(request.headers), "mirage",
                           cls.model_dump(), status, preview)
    on_mirage_event(s)
    return _with_cookie(resp, request, s)


def on_mirage_event(s: sessions.Session) -> None:
    """Schedule (debounced) Detective analysis."""
    analyzer.schedule(s.id)


async def forward(request: Request, s: sessions.Session, cls, path: str, query: str, body: bytes, body_text: str, ip: str) -> Response:
    url = settings.REAL_APP_URL.rstrip("/") + path + (f"?{query}" if query else "")
    req_headers = [(k, v) for k, v in request.headers.items() if k.lower() not in DROP_REQ]
    try:
        r = await http_client.request(request.method, url, headers=req_headers, content=body)
    except Exception as e:
        log.warning("real app unreachable: %s", e)
        resp = PlainTextResponse("502 Bad Gateway", status_code=502)
        await _log_and_publish(s, request.method, path, query, body_text, dict(request.headers), "real",
                               cls.model_dump(), 502, "real app unreachable")
        return _with_cookie(resp, request, s)
    resp = Response(content=r.content, status_code=r.status_code)
    for k, v in r.headers.multi_items():
        if k.lower() not in DROP_RESP:
            resp.headers.append(k, v)
    if r.status_code == 404:
        classifier.record_404(ip, path)
    await _log_and_publish(s, request.method, path, query, body_text, dict(request.headers), "real",
                           cls.model_dump(), r.status_code, _preview(r.content, r.headers.get("content-type", "")))
    return _with_cookie(resp, request, s)


@router.api_route("/{full_path:path}", methods=METHODS, include_in_schema=False)
async def gatekeeper(request: Request, full_path: str):
    path = request.url.path
    if path.startswith("/_soc/") or path.startswith("/c/"):  # never forward SOC/canary paths
        return PlainTextResponse("Not Found", status_code=404)
    body = await request.body()
    if len(body) > settings.MAX_BODY_BYTES:
        return PlainTextResponse("Request Entity Too Large", status_code=413)
    body_text = body.decode("utf-8", "replace")
    query = request.url.query or ""
    ip = sessions.get_client_ip(request)
    ua = request.headers.get("user-agent", "")
    s = sessions.resolve(request, ip, ua)

    rule = await check_rules(ip, path, query, body_text, ua)
    if rule is not None:
        await _log_and_publish(s, request.method, path, query, body_text, dict(request.headers), "blocked",
                               None, 403, f"blocked by {rule['id']}")
        await broadcast.publish("blocked", {"client_ip": ip, "rule_id": rule["id"], "path": path})
        return PlainTextResponse("Forbidden", status_code=403)

    if s.status == "sealed":  # "Apply & Seal" blocks this attacker's session (cookie or same IP within 60 min)
        await _log_and_publish(s, request.method, path, query, body_text, dict(request.headers), "blocked",
                               None, 403, "blocked: session sealed")
        await broadcast.publish("blocked", {"client_ip": ip, "rule_id": "SESSION-SEALED", "path": path})
        return PlainTextResponse("Forbidden", status_code=403)

    cls = classifier.classify(request.method, path, query, dict(request.headers), body_text, ip)
    if sessions.is_trusted(ip):  # company admins / office VPN: never diverted (applied block rules still apply)
        if cls.suspicious:
            cls = cls.model_copy(update={"reasons": [*cls.reasons, "trusted_ip: diversion skipped (TRUSTED_IPS)"]})
        return await forward(request, s, cls, path, query, body, body_text, ip)
    if s.is_diverted or cls.suspicious:
        return await divert(request, s, cls, path, query, body, body_text)
    return await forward(request, s, cls, path, query, body, body_text, ip)
