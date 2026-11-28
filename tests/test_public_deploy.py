"""Public-deployment hardening: SOC token, real client IP behind proxies, canary base URL."""
import httpx
import pytest
from fastapi.testclient import TestClient

from backend.gateway import classifier, db, gatekeeper, sessions
from backend.gateway.closer import rules as R
from backend.gateway.config import settings
from backend.gateway.detective import analyzer
from backend.gateway.main import app
from backend.gateway.mirage import engine, world

TOKEN = "test-soc-token"


def _real(request):
    return httpx.Response(200, html="<title>Real Portal</title>")


@pytest.fixture()
def pub(monkeypatch):
    monkeypatch.setattr(settings, "SOC_TOKEN", TOKEN)
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "ALLOW_DEMO_TOOLS", True)
    with TestClient(app) as c:
        gatekeeper.http_client = httpx.AsyncClient(transport=httpx.MockTransport(_real))
        db.wipe_all(); sessions.reset(); classifier.reset_state(); R.reset(); engine.reset(); world.reset(); analyzer.reset()
        yield c


def test_soc_api_requires_token(pub):
    assert pub.get("/_soc/health").status_code == 200  # public, reveals nothing
    for path in ["/_soc/stats", "/_soc/sessions", "/_soc/whoami"]:
        assert pub.get(path).status_code == 401
        assert pub.get(path, headers={"X-SOC-Token": "wrong"}).status_code == 401
        assert pub.get(path, headers={"X-SOC-Token": TOKEN}).status_code == 200
        assert pub.get(path, params={"token": TOKEN}).status_code == 200
    assert pub.post("/_soc/demo/reset").status_code == 401
    assert pub.post("/_soc/demo/reset", headers={"X-SOC-Token": TOKEN}).status_code == 200


def test_websocket_requires_token(pub):
    with pytest.raises(Exception):
        with pub.websocket_connect("/_soc/ws") as ws:
            ws.receive_json()
    with pub.websocket_connect(f"/_soc/ws?token={TOKEN}") as ws:
        assert ws.receive_json()["type"] == "hello"


def test_demo_ip_header_needs_token_when_public(pub):
    pub.get("/", headers={"X-Demo-Client-IP": "6.6.6.6"})  # stranger tries to spoof: ignored
    ips = [s["client_ip"] for s in pub.get("/_soc/sessions", headers={"X-SOC-Token": TOKEN}).json()]
    assert "6.6.6.6" not in ips
    pub.cookies.clear()
    pub.get("/", headers={"X-Demo-Client-IP": "203.0.113.5", "X-SOC-Token": TOKEN})  # simulator with token
    ips = [s["client_ip"] for s in pub.get("/_soc/sessions", headers={"X-SOC-Token": TOKEN}).json()]
    assert "203.0.113.5" in ips


def test_token_never_forwarded_to_real_app(pub):
    seen = []

    def spy(request):
        seen.append({k.lower() for k in request.headers})
        return httpx.Response(200, html="ok")
    gatekeeper.http_client = httpx.AsyncClient(transport=httpx.MockTransport(spy))
    pub.get("/", headers={"X-SOC-Token": TOKEN})
    assert seen and "x-soc-token" not in seen[0]


@pytest.mark.parametrize("header,value,expected", [
    ("cf-connecting-ip", {"CF-Connecting-IP": "8.8.4.4"}, "8.8.4.4"),
    ("x-forwarded-for", {"X-Forwarded-For": "1.1.1.1, 9.9.9.9"}, "9.9.9.9"),  # rightmost = added by our proxy
    ("x-forwarded-for", {"X-Forwarded-For": "not-an-ip"}, "testclient"),
])
def test_client_ip_from_proxy_header(pub, monkeypatch, header, value, expected):
    monkeypatch.setattr(settings, "CLIENT_IP_HEADER", header)
    me = pub.get("/_soc/whoami", headers={"X-SOC-Token": TOKEN, **value}).json()
    assert me["client_ip_seen"] == expected


def test_canary_base_auto_uses_public_url(pub, monkeypatch):
    monkeypatch.setattr(settings, "CANARY_BASE_URL", "auto")
    h = {"Host": "demo.example.org", "X-Forwarded-Proto": "https"}
    pub.post("/login", data={"username": "admin' OR 1=1 --", "password": "x"}, headers=h)
    txt = pub.get("/files/f3/download", headers=h).text
    assert "INTERNAL_API_ENDPOINT=https://demo.example.org/c/" in txt
