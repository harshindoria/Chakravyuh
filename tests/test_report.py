from datetime import datetime, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.gateway import classifier, db, gatekeeper, sessions
from backend.gateway.closer import report as REP
from backend.gateway.closer import rules as R
from backend.gateway.main import app

A = {"X-Demo-Client-IP": "203.0.113.77", "User-Agent": "sqlmap/1.7-dev (demo)"}


def _real(request):
    return httpx.Response(200, html="<title>Real Portal</title>")


@pytest.fixture()
def attacked():
    with TestClient(app) as c:
        gatekeeper.http_client = httpx.AsyncClient(transport=httpx.MockTransport(_real))
        db.wipe_all(); sessions.reset(); classifier.reset_state(); R.reset()
        from backend.gateway.mirage import engine, world
        engine.reset(); world.reset()
        c.get("/", headers={"X-Demo-Client-IP": "198.51.100.20", "User-Agent": "Mozilla/5.0"})  # benign other user
        c.cookies.clear()
        c.get("/.env", headers=A)
        c.post("/login", data={"username": "admin' OR 1=1 --", "password": "x"}, headers=A)
        c.get("/admin", headers=A)
        c.get("/files/f1/download", headers=A)
        sid = [s for s in c.get("/_soc/sessions").json() if s["status"] == "diverted"][0]["id"]
        tok = db.query_one("SELECT token FROM canary_tokens WHERE session_id = ?", (sid,))["token"]
        c.get(f"/c/{tok}.pdf", headers={"X-Demo-Client-IP": "198.18.0.9"})
        c.post(f"/_soc/sessions/{sid}/analyze")
        c.post(f"/_soc/sessions/{sid}/seal")
        yield c, sid


def test_report_json_fields(attacked):
    c, sid = attacked
    rep = REP.build_report_json(sid)
    assert rep["draft"] is True and rep["organisation"] == "Bharat Aerotech Systems Pvt Ltd"
    inc = rep["incident"]
    det = datetime.fromisoformat(inc["detected_at"].replace("Z", "+00:00"))
    assert datetime.fromisoformat(inc["cert_in_deadline"].replace("Z", "+00:00")) - det == timedelta(hours=6)
    assert datetime.fromisoformat(inc["dpdp_board_deadline"].replace("Z", "+00:00")) - det == timedelta(hours=72)
    assert "Targeted scanning" in inc["category"] and "Attempted data theft (decoy only)" in inc["category"]
    assert rep["attacker"]["ip"] == "203.0.113.77"
    events = db.query("SELECT * FROM events WHERE session_id = ? ORDER BY id", (sid,))
    assert [t["ts"] for t in rep["timeline"]] == [e["ts"] for e in events]
    imp = rep["impact_assessment"]
    assert imp["real_requests_after_detection"] == 0 and imp["real_data_accessed"] == "None"
    assert "Vendor_Specs_2026.pdf" in imp["decoy_files_accessed"]
    assert imp["canary_hits"][0]["source_ip"] == "198.18.0.9"
    assert len(rep["waf_rules"]) >= 2 and all(w["waf_snippet"] for w in rep["waf_rules"])
    assert any(a.startswith("Rule R-") for a in rep["actions_taken"])
    assert len(rep["tactics"]) >= 2


def test_post_diversion_real_event_flips_honesty_guard(attacked):
    c, sid = attacked
    db.execute("INSERT INTO events(session_id, ts, method, path, routed_to, response_status) VALUES (?,?,?,?,?,?)",
               (sid, db.now_iso(), "GET", "/records", "real", 200))
    imp = REP.build_report_json(sid)["impact_assessment"]
    assert imp["real_requests_after_detection"] == 1
    assert imp["real_data_accessed"] == "Review required"


def test_report_endpoint_and_pdf(attacked):
    c, sid = attacked
    r = c.post(f"/_soc/sessions/{sid}/report").json()
    assert r["pdf_url"] == f"/_soc/reports/{r['report_id']}.pdf"
    pdf = c.get(r["pdf_url"])
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    assert db.query_one("SELECT * FROM reports WHERE id = ?", (r["report_id"],))


def test_report_refused_for_normal_session(attacked):
    c, _ = attacked
    normal = [s for s in c.get("/_soc/sessions").json() if s["status"] == "normal"][0]["id"]
    assert c.post(f"/_soc/sessions/{normal}/report").status_code == 400
