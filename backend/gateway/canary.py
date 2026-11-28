"""Canary tokens: creation + /c/{token}[.png|.pdf] hit endpoint."""
import base64
import logging
import secrets

from fastapi import APIRouter, Request
from fastapi.responses import Response

from . import broadcast, db, sessions

log = logging.getLogger("chakravyuh.canary")
router = APIRouter()

# 1x1 transparent PNG
PIXEL = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
)

# Called after a hit so the Detective can re-score the session (set by detective at import time).
on_hit_callbacks: list = []


def create_token(session_id: str, kind: str, label: str) -> str:
    """Reuse the token if the same file was already created for this session."""
    row = db.query_one("SELECT token FROM canary_tokens WHERE session_id = ? AND label = ?", (session_id, label))
    if row:
        return row["token"]
    token = secrets.token_urlsafe(12)  # 16 url-safe chars
    db.execute(
        "INSERT INTO canary_tokens(token, session_id, kind, label, created_at) VALUES (?,?,?,?,?)",
        (token, session_id, kind, label, db.now_iso()),
    )
    return token


async def record_hit(token: str, source_ip: str, user_agent: str) -> dict | None:
    tok = db.query_one("SELECT * FROM canary_tokens WHERE token = ?", (token,))
    if not tok:
        log.info("unknown canary token hit: %r from %s", token[:40], source_ip)
        return None
    ts = db.now_iso()
    db.execute(
        "INSERT INTO canary_hits(token, session_id, ts, source_ip, user_agent) VALUES (?,?,?,?,?)",
        (token, tok["session_id"], ts, source_ip, (user_agent or "")[:500]),
    )
    data = {"session_id": tok["session_id"], "token": token, "label": tok["label"], "source_ip": source_ip,
            "user_agent": user_agent, "ts": ts}
    await broadcast.publish("canary_hit", data)
    await broadcast.publish_stats()
    for cb in on_hit_callbacks:
        try:
            cb(tok["session_id"])
        except Exception as e:
            log.warning("canary callback failed: %s", e)
    return data


def _strip_suffix(token: str) -> str:
    for suf in (".png", ".pdf"):
        if token.endswith(suf):
            return token[: -len(suf)]
    return token


@router.get("/c/{token}", include_in_schema=False)
async def canary_hit(token: str, request: Request):
    await record_hit(_strip_suffix(token), sessions.get_client_ip(request), request.headers.get("user-agent", ""))
    return Response(PIXEL, media_type="image/png", headers={"Cache-Control": "no-store"})
