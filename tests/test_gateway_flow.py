"""Gateway flow tests. The real app is replaced by an httpx.MockTransport."""
import httpx
import pytest
from fastapi.testclient import TestClient

from backend.gateway import classifier, db, gatekeeper, sessions
from backend.gateway.main import app

ATTACKER = {"X-Demo-Client-IP": "203.0.113.77", "User-Agent": "sqlmap/1.7-dev (demo)"}
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0"

calls: list[httpx.Request] = []


def _real_app(request: httpx.Request) -> httpx.Response:
    calls.append(request)
    return httpx.Response(200, html="<html><title>Real Portal</title></html>", headers={"server": "uvicorn"})


@pytest.fixture()
def client():
    with TestClient(app) as c:
        gatekeeper.http_client = httpx.AsyncClient(transport=httpx.MockTransport(_real_app))
        db.wipe_all()
        sessions.reset()
        from backend.gateway.mirage import engine as _e, world as _w
        _e.reset(); _w.reset()
        classifier.reset_state()
        calls.clear()
        yield c


def test_benign_forwarded(client):
    r = client.get("/", headers={"X-Demo-Client-IP": "198.51.100.20", "User-Agent": BROWSER_UA})
    assert r.status_code == 200 and "Real Portal" in r.text
    assert len(calls) == 1
    assert "x-demo-client-ip" not in {k.lower() for k in calls[0].headers}
    sess = client.get("/_soc/sessions").json()
    assert len(sess) == 1 and sess[0]["status"] == "normal"


def test_soc_paths_never_forwarded(client):
    client.get("/_soc/nope")
    client.get("/c/")
    assert calls == []


def test_sqli_diverted_and_sticky_and_never_forwarded(client):
    r = client.get("/search", params={"q": "' OR 1=1 --"}, headers=ATTACKER)
    assert r.status_code == 200
    sess = client.get("/_soc/sessions").json()
    assert len(sess) == 1 and sess[0]["status"] == "diverted" and sess[0]["diverted_at"]
    # benign follow-ups with the same cookie (TestClient keeps cookies) and a browser UA stay diverted
    for p in ["/", "/login", "/search?q=bolt", "/documents"]:
        client.get(p, headers={"User-Agent": BROWSER_UA})
    # cookie-less request from same IP is also diverted
    client.cookies.clear()
    client.get("/", headers={"X-Demo-Client-IP": "203.0.113.77", "User-Agent": "curl/8"})
    assert calls == [], "httpx must never be called for a diverted session"
    detail = client.get(f"/_soc/sessions/{sess[0]['id']}").json()
    assert all(e["routed_to"] == "mirage" for e in detail["events"])
    assert detail["event_count"] == 6


def test_websocket_hello_and_diversion(client):
    with client.websocket_connect("/_soc/ws") as ws:
        assert ws.receive_json()["type"] == "hello"
        client.get("/.env", headers=ATTACKER)
        types = [ws.receive_json()["type"] for _ in range(3)]
        assert types[0] == "session_diverted"
        assert "event" in types and "stats" in types


def test_health_and_stats(client):
    assert client.get("/_soc/health").json()["ok"] is True
    st = client.get("/_soc/stats").json()
    assert set(st) == {"total_requests", "diverted_sessions", "blocked_requests", "canary_hits", "rules_applied"}


# ---------------- Mirage: untrusted LLM output ----------------
from backend.gateway import llm
from backend.gateway.config import settings
from backend.gateway.mirage import engine


@pytest.mark.parametrize("bad", [
    None, "not a dict", {}, {"status": "abc", "content_type": "text/html", "body": "x"},
    {"status": 200, "content_type": "image/png", "body": "x"}, {"status": 9999, "content_type": "text/html", "body": "x"},
    {"status": 200, "content_type": "text/html", "body": "x" * 30000},
    {"status": 200, "content_type": "application/json", "body": "{not json"},
])
def test_llm_garbage_rejected(bad):
    assert engine.parse_llm_response(bad, None) is None


def test_llm_fragment_sanitised():
    frag = '<h1>Users</h1><script>alert(1)</script><a href="javascript:alert(1)" onclick="x()">x</a><iframe src="//e"></iframe>'
    mr = engine.parse_llm_response({"status": 200, "content_type": "text/html", "body": frag}, "admin")
    assert mr is not None
    low = mr.body.lower()
    assert "<script>alert" not in low and "javascript:" not in low and "onclick" not in low and "<iframe" not in low
    assert "/static/portal.css" in mr.body  # wrapped in the shared layout


def test_gemini_garbage_falls_back_without_500(client, monkeypatch):
    async def garbage(*a, **k):
        return {"status": "lol", "body": None}
    monkeypatch.setattr(llm, "generate_json", garbage)
    monkeypatch.setattr(settings, "LLM_PROVIDER", "gemini")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-not-a-real-key")
    client.get("/.env", headers=ATTACKER)
    client.post("/login", data={"username": "admin' OR 1=1 --", "password": "x"}, headers=ATTACKER)
    for p in ["/admin", "/admin/users", "/files", "/api/users", "/random-page"]:
        r = client.get(p, headers=ATTACKER)
        assert r.status_code in (200, 403, 404), p
    sid = db.query_one("SELECT id FROM sessions WHERE client_ip = ?", ("203.0.113.77",))["id"]
    name = sessions.get_world(sid)["employees"][0]["name"]
    assert name in client.get("/admin/users", headers=ATTACKER).text
    assert calls == []


def test_mirage_files_and_canary(client):
    client.post("/login", data={"username": "admin' OR 1=1 --", "password": "x"}, headers=ATTACKER)
    r = client.get("/files/f1/download", headers=ATTACKER)
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    r2 = client.get("/files/f3/download", headers=ATTACKER)
    assert "INTERNAL_API_ENDPOINT=" in r2.text and ("AI" + "za") not in r2.text  # no real-looking API key prefixes
    toks = db.query("SELECT * FROM canary_tokens")
    assert {t["kind"] for t in toks} == {"pdf", "env"}
    client.get("/files/f1/download", headers=ATTACKER)  # same file → token reused
    assert len(db.query("SELECT * FROM canary_tokens")) == 2
    tok = [t for t in toks if t["kind"] == "pdf"][0]["token"]
    assert client.get(f"/c/{tok}.pdf", headers={"X-Demo-Client-IP": "198.18.0.9"}).headers["content-type"] == "image/png"
    hits = db.query("SELECT * FROM canary_hits")
    assert len(hits) == 1 and hits[0]["source_ip"] == "198.18.0.9"
    assert client.get("/c/unknown-token.png").status_code == 200
    assert len(db.query("SELECT * FROM canary_hits")) == 1
