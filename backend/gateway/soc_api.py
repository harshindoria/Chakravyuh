"""SOC REST API + WebSocket under /_soc/*."""
import json

from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse

from . import broadcast, canary, classifier, db, sessions
from .broadcast import manager
from .config import settings
from .closer import report, rules
from .detective import analyzer
from .models import AnalysisResult

router = APIRouter(prefix="/_soc")


def _summary_rows(where: str = "", params: tuple = ()) -> list[dict]:
    rows = db.query(
        "SELECT s.id, s.client_ip, s.user_agent, s.first_seen, s.diverted_at, s.status, s.risk_score, s.severity,"
        " COUNT(e.id) AS event_count, MAX(e.ts) AS last_event_ts"
        " FROM sessions s LEFT JOIN events e ON e.session_id = s.id " + where +
        " GROUP BY s.id ORDER BY COALESCE(MAX(e.ts), s.first_seen) DESC",
        params,
    )
    return rows


def session_detail(session_id: str) -> dict | None:
    rows = _summary_rows("WHERE s.id = ?", (session_id,))
    if not rows:
        return None
    d = rows[0]
    raw = db.query_one("SELECT analysis_json, analysis_source FROM sessions WHERE id = ?", (session_id,))
    d["analysis"] = json.loads(raw["analysis_json"]) if raw and raw["analysis_json"] else None
    d["analysis_source"] = raw["analysis_source"] if raw else None
    d["events"] = [db.event_from_row(r) for r in db.query("SELECT * FROM events WHERE session_id = ? ORDER BY id", (session_id,))]
    d["canary_hits"] = db.query(
        "SELECT h.id, h.token, h.session_id, h.ts, h.source_ip, h.user_agent, t.label, t.kind"
        " FROM canary_hits h LEFT JOIN canary_tokens t ON t.token = h.token WHERE h.session_id = ? ORDER BY h.id",
        (session_id,),
    )
    d["canary_tokens"] = db.query("SELECT * FROM canary_tokens WHERE session_id = ? ORDER BY created_at", (session_id,))
    d["rules"] = db.query("SELECT * FROM rules WHERE session_id = ? ORDER BY created_at", (session_id,))
    rep = db.query_one("SELECT id FROM reports WHERE session_id = ? ORDER BY created_at DESC LIMIT 1", (session_id,))
    d["latest_report_url"] = f"/_soc/reports/{rep['id']}.pdf" if rep else None
    return d


@router.get("/health")
async def health():
    return {"ok": True, "llm_provider": settings.effective_llm_provider, "demo_mode": settings.DEMO_MODE,
            "llm_features": settings.llm_features}


@router.get("/whoami")
async def whoami(request: Request):
    """Deployment check: which client IP the gateway sees for YOU, and the proxy headers that produced it."""
    hdrs = {k: v for k, v in request.headers.items()
            if k in ("x-forwarded-for", "cf-connecting-ip", "x-real-ip", "x-forwarded-proto", "x-forwarded-host", "host")}
    return {"client_ip_seen": sessions.get_client_ip(request), "socket_peer": request.client.host if request.client else None,
            "client_ip_header_setting": settings.CLIENT_IP_HEADER or "(socket)", "proxy_headers": hdrs}


@router.get("/stats")
async def stats():
    return db.get_stats()


@router.get("/sessions")
async def list_sessions():
    return _summary_rows()


@router.get("/sessions/{session_id}")
async def get_session(session_id: str):
    d = session_detail(session_id)
    if d is None:
        raise HTTPException(404, "session not found")
    return d


def _require_session(session_id: str):
    if not db.query_one("SELECT id FROM sessions WHERE id = ?", (session_id,)):
        raise HTTPException(404, "session not found")


@router.post("/sessions/{session_id}/analyze")
async def analyze(session_id: str):
    _require_session(session_id)
    return (await analyzer.run_and_publish(session_id)).model_dump()


async def _analysis_for(session_id: str) -> AnalysisResult:
    raw = db.query_one("SELECT analysis_json FROM sessions WHERE id = ?", (session_id,))
    if raw and raw["analysis_json"]:
        try:
            return AnalysisResult.model_validate_json(raw["analysis_json"])
        except Exception:
            pass
    return await analyzer.run_and_publish(session_id)


@router.post("/sessions/{session_id}/rules/propose")
async def propose_rules(session_id: str):
    _require_session(session_id)
    return await rules.propose(session_id, await _analysis_for(session_id))


@router.post("/rules/{rule_id}/apply")
async def apply_rule(rule_id: str):
    r = await rules.apply(rule_id)
    if r is None:
        raise HTTPException(404, "rule not found")
    return r


@router.post("/sessions/{session_id}/seal")
async def seal_session(session_id: str):
    _require_session(session_id)
    if not any(r["status"] == "proposed" for r in rules.session_rules(session_id)) and not any(
            r["status"] == "applied" for r in rules.session_rules(session_id)):
        await rules.propose(session_id, await _analysis_for(session_id))  # nothing generated yet → generate first
    applied = await rules.seal(session_id)
    return {"applied": applied, "status": "sealed"}


@router.post("/sessions/{session_id}/report")
async def make_report(session_id: str):
    _require_session(session_id)
    if not db.query_one("SELECT analysis_json FROM sessions WHERE id = ?", (session_id,))["analysis_json"]:
        await analyzer.run_and_publish(session_id)
    try:
        rep = report.create_report(session_id)
    except report.ReportError as e:
        raise HTTPException(400, str(e))
    pdf_url = f"/_soc/reports/{rep['report_id']}.pdf"
    await broadcast.publish("report_ready", {"session_id": session_id, "report_id": rep["report_id"], "pdf_url": pdf_url})
    return {"report_id": rep["report_id"], "pdf_url": pdf_url}


@router.get("/reports/{report_id}.json")
async def get_report_json(report_id: str):
    row = db.query_one("SELECT report_json FROM reports WHERE id = ?", (report_id,))
    if not row:
        raise HTTPException(404, "report not found")
    return json.loads(row["report_json"])


@router.get("/reports/{report_id}.pdf")
async def get_report_pdf(report_id: str):
    row = db.query_one("SELECT pdf_path FROM reports WHERE id = ?", (report_id,))
    if not row:
        raise HTTPException(404, "report not found")
    return FileResponse(row["pdf_path"], media_type="application/pdf", filename=f"{report_id}.pdf")


def _require_demo():
    if not settings.demo_tools_enabled:
        raise HTTPException(403, "demo endpoints are disabled (set DEMO_MODE or ALLOW_DEMO_TOOLS)")


@router.post("/demo/reset")
async def demo_reset():
    _require_demo()
    from .mirage import engine, world
    db.wipe_all()
    sessions.reset()
    classifier.reset_state()
    rules.reset()
    engine.reset()
    world.reset()
    analyzer.reset()  # note: the LLM call budget is NOT reset — Google's per-minute quota doesn't reset either
    if settings.reports_dir.exists():
        for f in settings.reports_dir.glob("*.pdf"):
            f.unlink(missing_ok=True)
    await broadcast.publish("demo_reset", {})  # every open dashboard clears itself
    await broadcast.publish_stats()
    return {"ok": True}


@router.post("/demo/canary-open/{token}")
async def demo_canary_open(token: str):
    """Simulates the attacker opening the stolen file on their own machine (same code path as /c/{token})."""
    _require_demo()
    tok = db.query_one("SELECT session_id FROM canary_tokens WHERE token = ?", (token,))
    if not tok:
        raise HTTPException(404, "unknown token")
    s = sessions.get(tok["session_id"])
    hit = await canary.record_hit(token, s.client_ip if s else "unknown", "Demo: simulated document viewer")
    return hit


@router.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await manager.connect(ws)
    try:
        await manager.send(ws, "hello", {"message": "connected"})
        while True:
            msg = await ws.receive_text()
            if msg.strip().lower() == "ping":
                await manager.send(ws, "pong", {})
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        manager.disconnect(ws)
