import pytest
import httpx
from fastapi.testclient import TestClient

from backend.gateway import classifier, db, gatekeeper, sessions
from backend.gateway.closer import rules as R
from backend.gateway.closer.rules import BENIGN_SAMPLES, build_safe_rules, validate_regex
from backend.gateway.main import app

ATTACK = ["username=admin' OR 1=1 --&password=x", "q=' OR 1=1 --"]

@pytest.mark.parametrize("pattern", [".*", "(a+)+$", "(.*)*", ".*.*", "/login", "(?i)login", "a*", "", "x" * 301, "([a-z", r"(\w+){2,}"])
def test_bad_rules_rejected(pattern):
    ok, why = validate_regex(pattern, ATTACK + ["/login", "aaaa"])
    assert not ok, (pattern, why)


def test_rule_must_match_observed_payload():
    ok, why = validate_regex(r"(?i)union\s+select", ATTACK)
    assert not ok and "does not match" in why


def test_safe_rule_from_payload():
    rules = build_safe_rules({"query": [], "body": ATTACK[:1], "path": [], "user_agent": []})
    assert len(rules) == 1
    r = rules[0]
    import re
    rx = re.compile(r.pattern)
    assert rx.search(ATTACK[0]) and rx.search("username=ADMIN' or 1=1 --")
    assert not any(rx.search(b) for b in BENIGN_SAMPLES)
    assert "OR\\ 1=1" in r.pattern
    assert validate_regex(r.pattern, ATTACK)[0]


def test_benign_samples_count():
    assert len(BENIGN_SAMPLES) >= 15


calls = []


def _real(request):
    calls.append(request)
    return httpx.Response(200, html="<title>Real Portal</title>")


@pytest.fixture()
def client():
    with TestClient(app) as c:
        gatekeeper.http_client = httpx.AsyncClient(transport=httpx.MockTransport(_real))
        db.wipe_all(); sessions.reset(); classifier.reset_state(); R.reset(); calls.clear()
        from backend.gateway.mirage import engine, world
        engine.reset(); world.reset()
        yield c


def test_end_to_end_seal_blocks_reattack(client):
    A = {"X-Demo-Client-IP": "203.0.113.77", "User-Agent": "sqlmap/1.7-dev (demo)"}
    client.post("/login", data={"username": "admin' OR 1=1 --", "password": "x"}, headers=A)
    client.get("/admin", headers=A)
    sid = client.get("/_soc/sessions").json()[0]["id"]

    with client.websocket_connect("/_soc/ws") as ws:
        ws.receive_json()  # hello
        proposed = client.post(f"/_soc/sessions/{sid}/rules/propose").json()
        assert len(proposed) >= 2
        kinds = {r["kind"] for r in proposed}
        assert kinds == {"ip_block", "regex"}
        assert all(r["waf_snippet"] for r in proposed)
        res = client.post(f"/_soc/sessions/{sid}/seal").json()
        assert res["status"] == "sealed" and len(res["applied"]) == len(proposed)
        assert client.get(f"/_soc/sessions/{sid}").json()["status"] == "sealed"

        client.cookies.clear()
        r = client.post("/login", data={"username": "admin' OR 1=1 --", "password": "x"}, headers=A)
        assert r.status_code == 403 and r.text == "Forbidden"
        seen = set()
        for _ in range(30):
            m = ws.receive_json()
            seen.add(m["type"])
            if m["type"] == "blocked":
                assert m["data"]["client_ip"] == "203.0.113.77"
                break
        assert {"rule_proposed", "rule_applied", "session_sealed", "blocked"} <= seen

    # the payload rule also blocks the same SQLi from a different IP (payload-based enforcement)
    client.cookies.clear()
    r2 = client.post("/login", data={"username": "admin' OR 1=1 --", "password": "x"},
                     headers={"X-Demo-Client-IP": "198.51.100.99", "User-Agent": "Mozilla/5.0"})
    assert r2.status_code == 403
    # benign traffic from another IP still reaches the real app
    client.cookies.clear()
    calls.clear()
    ok = client.get("/search", params={"q": "bolt"}, headers={"X-Demo-Client-IP": "198.51.100.20", "User-Agent": "Mozilla/5.0"})
    assert ok.status_code == 200 and "Real Portal" in ok.text and len(calls) == 1
    assert client.get("/_soc/stats").json()["blocked_requests"] >= 2


def test_llm_bad_rule_replaced_by_safe_rule(client):
    from backend.gateway.models import RecommendedRule
    A = {"X-Demo-Client-IP": "203.0.113.50", "User-Agent": "curl/8"}
    client.get("/search", params={"q": "' OR 1=1 --"}, headers=A)
    sid = client.get("/_soc/sessions").json()[0]["id"]
    out = R.validated_rules(sid, "203.0.113.50", [
        RecommendedRule(kind="regex", target="query", pattern=".*", description="too broad"),
        RecommendedRule(kind="ip_block", target="ip", pattern="8.8.8.8", description="wrong ip"),
    ])
    pats = [r.pattern for r in out]
    assert ".*" not in pats and "8.8.8.8" not in pats
    assert "203.0.113.50" in pats and any(r.kind == "regex" and r.target == "query" for r in out)


def test_rule_regex_errors_never_crash():
    R.reset()
    R._applied.append({"id": "R-bad", "kind": "regex", "target": "query", "pattern": "("})
    assert R.check("1.2.3.4", "/", "q=x", "", "ua") is None
    R.reset()


def test_never_ip_block_localhost_or_trusted(client, monkeypatch):
    from backend.gateway.config import settings
    from backend.gateway.models import RecommendedRule
    monkeypatch.setattr(settings, "TRUSTED_IPS", "198.51.100.0/24")
    for ip in ["127.0.0.1", "::1"]:
        client.cookies.clear()
        client.get("/search", params={"q": "' OR 1=1 --"}, headers={"X-Demo-Client-IP": ip})
        sid = [s for s in client.get("/_soc/sessions").json() if s["client_ip"] == ip][0]["id"]
        out = R.validated_rules(sid, ip, [RecommendedRule(kind="ip_block", target="ip", pattern=ip, description="x")])
        assert not any(r.kind == "ip_block" for r in out), ip
        assert any(r.kind == "regex" for r in out)  # the payload rule is still generated
    assert not R._blockable_ip("198.51.100.9") and R._blockable_ip("203.0.113.77")


def test_seal_blocks_localhost_recon_only_attacker(client):
    """Regression: a browser on 127.0.0.1 that only probed paths was 'sealed' but never blocked."""
    L = {"X-Demo-Client-IP": "127.0.0.1", "User-Agent": "Mozilla/5.0"}
    client.get("/admin", headers=L)
    client.get("/phpmyadmin", headers=L)
    sid = client.get("/_soc/sessions").json()[0]["id"]
    rules = client.post(f"/_soc/sessions/{sid}/rules/propose").json()
    assert not any(r["kind"] == "ip_block" for r in rules)  # never IP-block the operator's own machine
    assert any(r["target"] == "path" for r in rules), "recon-only attack must still get a path rule"
    client.post(f"/_soc/sessions/{sid}/seal")
    calls.clear()
    for p in ["/", "/admin", "/files", "/login"]:
        assert client.get(p, headers=L).status_code == 403, p  # sealed session → blocked
    client.cookies.clear()
    assert client.get("/", headers=L).status_code == 403  # same IP without cookie, within 60 min
    assert calls == []
    # a different visitor is unaffected
    client.cookies.clear()
    assert client.get("/", headers={"X-Demo-Client-IP": "198.51.100.50"}).status_code == 200
    # Reset demo unlocks the laptop
    client.post("/_soc/demo/reset")
    client.cookies.clear()
    assert client.get("/", headers=L).status_code == 200


def test_recon_path_rule_is_safe():
    rules = build_safe_rules({"query": [], "body": [], "path": ["/.env", "/phpmyadmin/index.php"], "user_agent": []})
    import re
    rx = re.compile(rules[0].pattern)
    assert rx.search("/.env") and not any(rx.search(b) for b in BENIGN_SAMPLES)
