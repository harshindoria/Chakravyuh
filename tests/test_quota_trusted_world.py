"""Gemini quota guard, Detective AI pacing, trusted IPs, per-attacker random world."""
import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.gateway import classifier, db, gatekeeper, llm, sessions
from backend.gateway.closer import rules as R
from backend.gateway.config import settings
from backend.gateway.detective import analyzer
from backend.gateway.main import app
from backend.gateway.mirage import engine, world

calls = []


def _real(request):
    calls.append(request)
    return httpx.Response(200, html="<title>Real Portal</title>")


@pytest.fixture()
def client():
    with TestClient(app) as c:
        gatekeeper.http_client = httpx.AsyncClient(transport=httpx.MockTransport(_real))
        db.wipe_all(); sessions.reset(); classifier.reset_state(); R.reset(); engine.reset(); world.reset()
        analyzer.reset(); llm.reset_budget(); calls.clear()
        yield c


# ---------------- quota guard ----------------
def test_budget_caps_real_calls(monkeypatch):
    llm.reset_budget()
    monkeypatch.setattr(settings, "LLM_PROVIDER", "gemini")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-not-a-real-key")
    monkeypatch.setattr(settings, "LLM_MAX_CALLS_PER_MIN", 4)
    sent = []

    async def fake(system, contents, timeout):
        sent.append(1)
        return {"ok": True}
    monkeypatch.setattr(llm, "_gemini_json", fake)
    results = [asyncio.run(llm.generate_json("s", "u", "", 1)) for _ in range(10)]
    assert len(sent) == 4, "only 4 real calls per minute may leave the machine"
    assert results[:4] == [{"ok": True}] * 4 and results[4:] == [None] * 6


def _fake_gemini(monkeypatch, behaviour):
    """behaviour: model -> 'ok' | '429' | '503'. Returns the list of models actually called."""
    from types import SimpleNamespace as NS
    called = []

    async def generate_content(model, contents, config):
        called.append(model)
        b = behaviour.get(model, "ok")
        if b == "429":
            raise RuntimeError("429 RESOURCE_EXHAUSTED. {'quotaId': 'GenerateRequestsPerDayPerProjectPerModel-FreeTier', 'retryDelay': '45976s'}")
        if b == "503":
            raise RuntimeError("503 UNAVAILABLE. high demand")
        return NS(text='{"model": "%s"}' % model)
    monkeypatch.setattr(llm, "_gemini_client", NS(aio=NS(models=NS(generate_content=generate_content))))
    return called


def test_gemini_falls_back_to_next_model_and_remembers(monkeypatch):
    llm.reset_budget()
    monkeypatch.setattr(settings, "LLM_PROVIDER", "gemini")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-not-a-real-key")
    monkeypatch.setattr(settings, "LLM_MAX_CALLS_PER_MIN", 100)
    monkeypatch.setattr(settings, "GEMINI_MODEL", "m-primary")
    monkeypatch.setattr(settings, "GEMINI_FALLBACK_MODELS", "m-busy, m-backup")
    called = _fake_gemini(monkeypatch, {"m-primary": "429", "m-busy": "503", "m-backup": "ok"})
    assert asyncio.run(llm.generate_json("s", "u", "", 5)) == {"model": "m-backup"}
    assert called == ["m-primary", "m-busy", "m-backup"]
    called.clear()
    assert asyncio.run(llm.generate_json("s", "u", "", 5)) == {"model": "m-backup"}
    assert called == ["m-backup"], "models out of quota / busy are skipped on later calls"


def test_all_gemini_models_exhausted_falls_back_offline(monkeypatch):
    llm.reset_budget()
    monkeypatch.setattr(settings, "LLM_PROVIDER", "gemini")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-not-a-real-key")
    monkeypatch.setattr(settings, "GEMINI_MODEL", "m1")
    monkeypatch.setattr(settings, "GEMINI_FALLBACK_MODELS", "m2")
    called = _fake_gemini(monkeypatch, {"m1": "429", "m2": "429"})
    assert asyncio.run(llm.generate_json("s", "u", "", 5)) is None
    assert asyncio.run(llm.generate_json("s", "u", "", 5)) is None
    assert called == ["m1", "m2"], "no further calls while every model is cooling down"


# ---------------- Detective pacing ----------------
def test_detective_ai_paced_and_merged(client, monkeypatch):
    monkeypatch.setattr(settings, "LLM_PROVIDER", "gemini")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-not-a-real-key")
    monkeypatch.setattr(settings, "MIRAGE_USE_LLM", False)
    ai_calls = []

    async def fake_llm(system, user, schema, timeout):
        ai_calls.append(system[:20])
        return {"summary": "AI says: SQL injection then data theft.", "intent": "Steal vendor data.",
                "tactics": [{"mitre_id": "T1190", "name": "Exploit Public-Facing Application"}],
                "tools_guess": ["sqlmap"], "assets_targeted": ["/login"], "iocs": ["203.0.113.9"],
                "risk_score": 70, "severity": "high", "next_likely_step": "Dump the users table.",
                "recommended_rules": [], "code_fix_suggestion": None}
    monkeypatch.setattr(llm, "generate_json", fake_llm)
    A = {"X-Demo-Client-IP": "203.0.113.9", "User-Agent": "sqlmap/1.7"}
    client.post("/login", data={"username": "admin' OR 1=1 --", "password": "x"}, headers=A)
    sid = client.get("/_soc/sessions").json()[0]["id"]
    for _ in range(5):  # forced analyses in a burst
        client.post(f"/_soc/sessions/{sid}/analyze")
    assert len(ai_calls) <= 2, "Detective must not call the LLM on every analysis"
    det = client.get(f"/_soc/sessions/{sid}").json()
    assert det["analysis_source"] in ("ai", "ai+rules")
    assert det["analysis"]["summary"].startswith("AI says")
    assert det["analysis"]["risk_score"] >= 70  # facts refreshed, never lower than the AI's view


def test_mirage_never_calls_llm_when_disabled(client, monkeypatch):
    monkeypatch.setattr(settings, "LLM_PROVIDER", "gemini")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-not-a-real-key")
    monkeypatch.setattr(settings, "MIRAGE_USE_LLM", False)
    monkeypatch.setattr(settings, "DETECTIVE_USE_LLM", False)
    sent = []

    async def spy(*a, **k):
        sent.append(1)
        return None
    monkeypatch.setattr(llm, "_gemini_json", spy)
    A = {"X-Demo-Client-IP": "203.0.113.10"}
    client.post("/login", data={"username": "admin' OR 1=1 --", "password": "x"}, headers=A)
    for p in ["/admin", "/admin/users", "/files", "/files/f1/download", "/api/users"]:
        assert client.get(p, headers=A).status_code == 200
    assert sent == []


# ---------------- trusted IPs ----------------
def test_trusted_ip_never_diverted(client, monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_IPS", "10.0.0.0/8, 198.51.100.7")
    for ip in ["10.1.2.3", "198.51.100.7"]:
        calls.clear()
        client.cookies.clear()
        r = client.get("/admin", params={"q": "' OR 1=1 --"}, headers={"X-Demo-Client-IP": ip})
        assert r.status_code == 200 and "Real Portal" in r.text and len(calls) == 1
    assert all(s["status"] == "normal" for s in client.get("/_soc/sessions").json())
    ev = db.query("SELECT classification_json FROM events")
    assert all("trusted_ip" in e["classification_json"] for e in ev)
    client.cookies.clear()
    calls.clear()
    client.get("/admin", headers={"X-Demo-Client-IP": "203.0.113.11"})  # untrusted → mirage
    assert calls == []


def test_malformed_trusted_entries_ignored(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_IPS", "not-an-ip, 10.0.0.0/8")
    assert sessions.is_trusted("10.9.9.9") and not sessions.is_trusted("11.0.0.1")
    assert not sessions.is_trusted("garbage")


# ---------------- random world ----------------
def test_each_attacker_gets_a_different_stable_world(client):
    names = {}
    for ip in ["203.0.113.21", "203.0.113.22"]:
        client.cookies.clear()
        h = {"X-Demo-Client-IP": ip}
        client.post("/login", data={"username": "admin' OR 1=1 --", "password": "x"}, headers=h)
        first = client.get("/admin/users", headers=h).text
        sid = db.query_one("SELECT id FROM sessions WHERE client_ip = ?", (ip,))["id"]
        w = sessions.get_world(sid)
        assert len(w["employees"]) == 8 and len({e["name"] for e in w["employees"]}) == 8
        assert all(e["email"].endswith("@bharataero.example") for e in w["employees"])
        assert [f["name"] for f in w["files"]][0] == "Vendor_Specs_2026.pdf"
        engine.reset()  # bypass the page cache: the world itself must stay the same
        assert client.get("/admin/users", headers=h).text == first
        names[ip] = [e["name"] for e in w["employees"]]
    assert names["203.0.113.21"] != names["203.0.113.22"]


def test_rules_view_published_before_slow_ai(client, monkeypatch):
    """The profile must fill instantly; the slow AI answer replaces it afterwards."""
    monkeypatch.setattr(settings, "LLM_PROVIDER", "gemini")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-not-a-real-key")

    async def slow_ai(system, user, schema, timeout):
        await asyncio.sleep(0.5)
        return None  # e.g. timeout
    monkeypatch.setattr(llm, "generate_json", slow_ai)
    A = {"X-Demo-Client-IP": "203.0.113.30"}
    client.get("/.env", headers=A)
    sid = client.get("/_soc/sessions").json()[0]["id"]
    with client.websocket_connect("/_soc/ws") as ws:
        ws.receive_json()  # hello
        client.post(f"/_soc/sessions/{sid}/analyze")
        updates = []
        while len(updates) < 2:
            m = ws.receive_json()
            if m["type"] == "analysis_update":
                updates.append(m["data"]["source"])
    assert updates == ["rules", "rules"]


def test_reset_notifies_dashboards(client):
    with client.websocket_connect("/_soc/ws") as ws:
        ws.receive_json()
        client.post("/_soc/demo/reset")
        assert ws.receive_json()["type"] == "demo_reset"
