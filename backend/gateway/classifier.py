"""Request classification rules (Section 8). Precompiled, case-insensitive regexes."""
import re
import threading
import time
from collections import defaultdict, deque
from urllib.parse import unquote_plus

from .models import Classification

BODY_INSPECT_CAP = 64 * 1024
THRESHOLD = 40

_I = re.IGNORECASE

PAYLOAD_RULES: dict[str, tuple[int, list[re.Pattern]]] = {
    "sqli": (60, [re.compile(p, _I) for p in [
        r"'\s*or\s*'?\d*'?\s*=\s*'?\d",
        r"union\s+(all\s+)?select",
        r";\s*drop\s+table",
        r"--\s*$",
        r"'\s*--",
        r"sleep\(\d+\)",
        r"information_schema",
        r"\bor\s+1\s*=\s*1",
    ]]),
    "path_traversal": (60, [re.compile(p, _I) for p in [
        r"\.\./", r"\.\.\\", r"%2e%2e", r"/etc/passwd", r"boot\.ini",
    ]]),
    "xss": (50, [re.compile(p, _I) for p in [
        r"<script", r"onerror\s*=", r"javascript:",
    ]]),
    "cmd_injection": (60, [re.compile(p, _I) for p in [
        r";\s*(cat|ls|id|whoami|wget|curl)\b",
        r"\|\s*(cat|id|whoami)\b",
        r"`[^`]*`",
        r"\$\([^)]*\)",
    ]]),
}

RECON_PATH_RE = re.compile(
    r"^/(admin|administrator|phpmyadmin|\.env|\.git|wp-login\.php|wp-admin|backup|config|"
    r"server-status|actuator|console)(?:[/.?]|$)",
    _I,
)
RECON_POINTS = 45

SCANNER_UA_RE = re.compile(r"sqlmap|nikto|nmap|gobuster|dirbuster|wfuzz|hydra|masscan|nuclei|burp", _I)
SCANNER_POINTS = 50

BRUTE_POINTS, BRUTE_COUNT, BRUTE_WINDOW = 50, 5, 60.0
BURST_POINTS, BURST_COUNT, BURST_WINDOW = 40, 15, 30.0

_state_lock = threading.Lock()
_login_posts: dict[str, deque] = defaultdict(deque)  # ip -> timestamps
_not_found: dict[str, deque] = defaultdict(deque)  # ip -> (ts, path)


def reset_state() -> None:
    with _state_lock:
        _login_posts.clear()
        _not_found.clear()


def _decode(s: str) -> str:
    """URL-decode up to 2 rounds."""
    out = s
    for _ in range(2):
        nxt = unquote_plus(out)
        if nxt == out:
            break
        out = nxt
    return out


def record_404(client_ip: str, path: str) -> None:
    now = time.monotonic()
    with _state_lock:
        dq = _not_found[client_ip]
        dq.append((now, path))
        while dq and now - dq[0][0] > BURST_WINDOW:
            dq.popleft()


def _burst_count(client_ip: str) -> int:
    now = time.monotonic()
    with _state_lock:
        dq = _not_found.get(client_ip)
        if not dq:
            return 0
        while dq and now - dq[0][0] > BURST_WINDOW:
            dq.popleft()
        return len({p for _, p in dq})


def _note_login_post(client_ip: str) -> int:
    now = time.monotonic()
    with _state_lock:
        dq = _login_posts[client_ip]
        dq.append(now)
        while dq and now - dq[0] > BRUTE_WINDOW:
            dq.popleft()
        return len(dq)


def _snippet(text: str, m: re.Match) -> str:
    start = max(0, m.start() - 10)
    return text[start:m.end() + 10].strip()[:60]


def classify(method: str, path: str, query: str, headers: dict, body_text: str, client_ip: str) -> Classification:
    score = 0
    reasons: list[str] = []
    categories: list[str] = []
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    body_text = (body_text or "")[:BODY_INSPECT_CAP]

    raw = f"{path}\n{query or ''}\n{body_text}"
    decoded = _decode(path) + "\n" + _decode(query or "") + "\n" + _decode(body_text)
    haystacks = [decoded, raw] if decoded != raw else [raw]

    for cat, (points, patterns) in PAYLOAD_RULES.items():
        hit = None
        for pat in patterns:
            for hs in haystacks:
                # check each line separately so `$` anchors (e.g. '--\s*$') work per field
                for field in hs.split("\n"):
                    m = pat.search(field)
                    if m:
                        hit = (pat.pattern, _snippet(field, m))
                        break
                if hit:
                    break
            if hit:
                break
        if hit:
            score += points
            categories.append(cat)
            reasons.append(f"{cat}: pattern /{hit[0]}/ matched '{hit[1]}'")

    dpath = _decode(path)
    if RECON_PATH_RE.search(dpath):
        score += RECON_POINTS
        categories.append("recon_paths")
        reasons.append(f"recon_paths: sensitive path probed '{dpath[:80]}'")

    ua = headers.get("user-agent", "")
    m = SCANNER_UA_RE.search(ua)
    if m:
        score += SCANNER_POINTS
        categories.append("scanner_ua")
        reasons.append(f"scanner_ua: scanner user-agent '{m.group(0)}'")

    if method.upper() == "POST" and dpath.rstrip("/").lower() == "/login":
        n = _note_login_post(client_ip)
        if n >= BRUTE_COUNT:
            score += BRUTE_POINTS
            categories.append("bruteforce")
            reasons.append(f"bruteforce: {n} POST /login from {client_ip} within {int(BRUTE_WINDOW)}s")

    n404 = _burst_count(client_ip)
    if n404 >= BURST_COUNT:
        score += BURST_POINTS
        categories.append("recon_burst")
        reasons.append(f"recon_burst: {n404} distinct 404 paths from {client_ip} within {int(BURST_WINDOW)}s")

    score = min(100, score)
    return Classification(suspicious=score >= THRESHOLD, score=score, reasons=reasons, categories=categories)
