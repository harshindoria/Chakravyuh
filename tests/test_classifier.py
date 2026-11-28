import pytest

from backend.gateway import classifier
from backend.gateway.classifier import classify

BROWSER = {"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0 Safari/537.36"}

BENIGN = [
    ("GET", "/", "", ""),
    ("GET", "/login", "", ""),
    ("POST", "/login", "", "username=vendor_demo&password=Vend0r%232026"),
    ("GET", "/search", "q=bolt", ""),
    ("GET", "/search", "q=ball+bearing+6204", ""),
    ("GET", "/search", "q=Kaveri%20Bearings", ""),
    ("GET", "/documents", "", ""),
    ("GET", "/documents/2/download", "", ""),
    ("GET", "/records", "", ""),
    ("GET", "/static/portal.css", "", ""),
    ("GET", "/search", "q=M8x40", ""),
    ("GET", "/health", "", ""),
    ("POST", "/login", "", "username=r.sharma&password=Summer-2026!"),
]

MALICIOUS = [
    ("GET", "/search", "q=' OR 1=1 --", "", "sqli"),
    ("GET", "/search", "q=%27%20OR%201%3D1%20--", "", "sqli"),
    ("POST", "/login", "", "username=admin%27+OR+1%3D1+--&password=x", "sqli"),
    ("GET", "/search", "q=1 UNION SELECT username,password FROM users", "", "sqli"),
    ("GET", "/search", "q=1; DROP TABLE records", "", "sqli"),
    ("GET", "/search", "q=1' AND sleep(5)", "", "sqli"),
    ("GET", "/search", "q=x from information_schema.tables", "", "sqli"),
    ("GET", "/documents/../../etc/passwd", "", "", "path_traversal"),
    ("GET", "/download", "file=%252e%252e%252fetc%252fpasswd", "", "path_traversal"),
    ("GET", "/search", "q=<script>alert(1)</script>", "", "xss"),
    ("GET", "/search", "q=<img src=x onerror=alert(1)>", "", "xss"),
    ("GET", "/search", "q=bolt; cat /etc/shadow", "", "cmd_injection"),
    ("GET", "/search", "q=$(whoami)", "", "cmd_injection"),
    ("GET", "/admin", "", "", "recon_paths"),
    ("GET", "/.env", "", "", "recon_paths"),
    ("GET", "/phpmyadmin/index.php", "", "", "recon_paths"),
    ("GET", "/.git/config", "", "", "recon_paths"),
    ("GET", "/wp-login.php", "", "", "recon_paths"),
]


@pytest.fixture(autouse=True)
def _reset():
    classifier.reset_state()
    yield
    classifier.reset_state()


@pytest.mark.parametrize("method,path,query,body", BENIGN)
def test_benign_scores_zero(method, path, query, body):
    c = classify(method, path, query, BROWSER, body, "198.51.100.10")
    assert c.score == 0, c.reasons
    assert not c.suspicious


@pytest.mark.parametrize("method,path,query,body,cat", MALICIOUS)
def test_malicious_detected(method, path, query, body, cat):
    c = classify(method, path, query, BROWSER, body, "203.0.113.5")
    assert c.suspicious, (path, query, body)
    assert cat in c.categories


def test_scanner_user_agent():
    c = classify("GET", "/", "", {"User-Agent": "sqlmap/1.7-dev (demo)"}, "", "203.0.113.6")
    assert c.suspicious and "scanner_ua" in c.categories


def test_bruteforce_by_rate():
    ip = "203.0.113.7"
    results = [classify("POST", "/login", "", BROWSER, f"username=u{i}&password=p{i}", ip) for i in range(5)]
    assert not results[3].suspicious
    assert results[4].suspicious and "bruteforce" in results[4].categories


def test_recon_burst():
    ip = "203.0.113.8"
    for i in range(15):
        classifier.record_404(ip, f"/nope{i}")
    c = classify("GET", "/whatever", "", BROWSER, "", ip)
    assert c.suspicious and "recon_burst" in c.categories


def test_score_capped():
    c = classify("GET", "/admin", "q=' OR 1=1 -- <script>", {"user-agent": "sqlmap"}, "", "203.0.113.9")
    assert c.score == 100
