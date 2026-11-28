"""Propose / validate / apply WAF rules, and enforce applied rules at the gateway.

Every regex (LLM or not) is validated: length, compiles, no nested quantifiers, no empty match,
must not match BENIGN_SAMPLES, must match at least one real malicious payload from the session.
"""
import ipaddress
import json
import logging
import re
import secrets
import threading

from .. import broadcast, db, sessions
from ..classifier import PAYLOAD_RULES, RECON_PATH_RE, SCANNER_UA_RE, _decode
from ..models import AnalysisResult, RecommendedRule
from . import prompts

log = logging.getLogger("chakravyuh.rules")

BENIGN_SAMPLES = [
    "/", "/login", "/records", "/search", "/documents", "/documents/1/download", "/documents/3/download",
    "/static/portal.css", "/health", "/favicon.ico",
    "q=bolt", "q=bearing", "q=ball bearing 6204", "q=Kaveri Bearings", "q=M8x40", "q=sensor 0-250 bar",
    "q=O-ring kit, Viton", "q=BA-BLT-0101",
    "username=vendor_demo&password=Vend0r#2026", "username=r.sharma&password=Summer-2026!",
    "username=a.kulkarni&password=Pass@1234",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/17.5 Safari/605.1.15",
    "python-requests/2.32 (benign demo client)",
]

MAX_LEN = 300
MIN_SUBSTRING = 5  # avoid over-broad rules such as a bare '--'
_NESTED = [
    re.compile(r"\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)\s*[+*{]"),  # (a+)+  (.*)*  (\w+){2,}
    re.compile(r"\.[*+].*\.[*+]"),  # .*.*  .+.*
]
_TEXT_TARGETS = ("path", "query", "body", "user_agent")

_applied: list[dict] = []
_compiled: dict[str, re.Pattern] = {}
_lock = threading.Lock()


# ---------------- validation ----------------
def validate_regex(pattern: str, malicious_samples: list[str]) -> tuple[bool, str]:
    if not pattern or len(pattern) > MAX_LEN:
        return False, "empty or too long"
    try:
        rx = re.compile(pattern)
    except re.error as e:
        return False, f"does not compile: {e}"
    for n in _NESTED:
        if n.search(pattern):
            return False, "nested quantifier / ReDoS risk"
    if rx.search("") is not None:
        return False, "matches the empty string"
    for b in BENIGN_SAMPLES:
        if rx.search(b):
            return False, f"too broad: matches benign sample {b!r}"
    if not any(rx.search(m) for m in malicious_samples):
        return False, "does not match any observed malicious payload"
    return True, "ok"


def _variants(s: str) -> list[str]:
    d = _decode(s or "")
    return [s, d] if d != s else [s]


def malicious_samples(session_id: str) -> dict[str, list[str]]:
    """Real payloads from the session's suspicious events, by target."""
    out: dict[str, list[str]] = {t: [] for t in _TEXT_TARGETS}
    for e in db.query("SELECT * FROM events WHERE session_id = ? AND routed_to = 'mirage' ORDER BY id", (session_id,)):
        cls = json.loads(e["classification_json"]) if e["classification_json"] else {}
        if not cls.get("categories"):
            continue
        hdrs = json.loads(e["headers_json"] or "{}")
        for t, val in (("path", e["path"]), ("query", e["query"]), ("body", e["body_preview"]),
                       ("user_agent", hdrs.get("user-agent", ""))):
            if val:
                out[t].extend(v for v in _variants(val) if v not in out[t])
    return out


def build_safe_rules(samples: dict[str, list[str]]) -> list[RecommendedRule]:
    """Escape the shortest distinguishing malicious substring (e.g. "' OR 1=1"), case-insensitive."""
    rules: list[RecommendedRule] = []
    for target in ("query", "body", "path"):
        candidates: list[str] = []  # in classifier pattern order, so "' OR 1=1" beats a bare "--"
        for s in samples.get(target, []):
            for cat, (_pts, pats) in PAYLOAD_RULES.items():
                for p in pats:
                    for field in s.split("\n"):
                        m = p.search(field)
                        c = m.group(0).strip() if m else ""
                        if len(c) >= MIN_SUBSTRING and c not in candidates:
                            candidates.append(c)
        for cand in candidates:
            pattern = "(?i)" + re.escape(cand)
            ok, _ = validate_regex(pattern, samples[target])
            if ok:
                rules.append(RecommendedRule(kind="regex", target=target, pattern=pattern,
                                             description=f"Block {target} payload containing {cand!r}"))
                break
    if not any(r.target == "path" for r in rules):
        # recon-only attackers (/phpmyadmin, /.env, /admin…): block the probed sensitive path
        for s in samples.get("path", []):
            m = RECON_PATH_RE.match(s)
            if m:
                pattern = "(?i)^/" + re.escape(m.group(1)) + r"(?:[/.?]|$)"
                if validate_regex(pattern, samples["path"])[0]:
                    rules.append(RecommendedRule(kind="regex", target="path", pattern=pattern,
                                                 description=f"Block probes of sensitive path /{m.group(1)}"))
                    break
    for ua in samples.get("user_agent", []):
        m = SCANNER_UA_RE.search(ua)
        if m:
            pattern = "(?i)" + re.escape(m.group(0))
            if validate_regex(pattern, samples["user_agent"])[0]:
                rules.append(RecommendedRule(kind="regex", target="user_agent", pattern=pattern,
                                             description=f"Block scanner user-agent '{m.group(0)}'"))
                break
    return rules


def _valid_ip(p: str) -> bool:
    try:
        ipaddress.ip_address(p)
        return True
    except ValueError:
        return False


def _blockable_ip(p: str) -> bool:
    """Never IP-block this machine (loopback) or a TRUSTED_IPS address — that would lock out the operator."""
    if not _valid_ip(p) or ipaddress.ip_address(p).is_loopback:
        return False
    return not sessions.is_trusted(p)


def validated_rules(session_id: str, client_ip: str, recommended: list[RecommendedRule]) -> list[RecommendedRule]:
    samples = malicious_samples(session_id)
    out: list[RecommendedRule] = []
    need_safe = False
    for r in recommended:
        if r.kind == "ip_block":
            if r.pattern == client_ip and _blockable_ip(r.pattern):
                out.append(RecommendedRule(kind="ip_block", target="ip", pattern=r.pattern, description=r.description))
            continue
        if r.target not in _TEXT_TARGETS:
            need_safe = True
            continue
        ok, why = validate_regex(r.pattern, samples.get(r.target, []))
        if ok:
            out.append(r)
        else:
            log.info("discarded rule %r: %s", r.pattern[:80], why)
            need_safe = True
    if need_safe or not any(r.kind == "regex" for r in out):
        out.extend(build_safe_rules(samples))
    if _blockable_ip(client_ip) and not any(r.kind == "ip_block" for r in out):
        out.insert(0, RecommendedRule(kind="ip_block", target="ip", pattern=client_ip,
                                      description=f"Block attacker IP {client_ip}"))
    seen, dedup = set(), []
    for r in out:
        k = (r.kind, r.target, r.pattern)
        if k not in seen:
            seen.add(k)
            dedup.append(r)
    return dedup


def waf_snippet(rule_id: str, r: RecommendedRule) -> str:
    if r.kind == "ip_block":
        return prompts.NGINX_DENY.format(ip=r.pattern) + f"\nSecRule REMOTE_ADDR \"@ipMatch {r.pattern}\" \"id:{_num(rule_id)},phase:1,deny,status:403,msg:'Chakravyuh {rule_id}'\""
    return prompts.MODSEC_RULE.format(var=prompts.MODSEC_VARS[r.target], pattern=r.pattern.replace('"', '\\"'),
                                      n=_num(rule_id), msg=f"Chakravyuh {rule_id}: " + re.sub(r"[\"'\\]", "", r.description)[:80])


def _num(rule_id: str) -> int:
    return 900000 + int(rule_id[2:], 16) % 99999


# ---------------- propose / apply / seal ----------------
def session_rules(session_id: str) -> list[dict]:
    return db.query("SELECT * FROM rules WHERE session_id = ? ORDER BY created_at, id", (session_id,))


async def propose(session_id: str, analysis: AnalysisResult) -> list[dict]:
    s = sessions.get(session_id)
    existing = {(r["kind"], r["target"], r["pattern"]) for r in session_rules(session_id)}
    for r in validated_rules(session_id, s.client_ip, analysis.recommended_rules):
        if (r.kind, r.target, r.pattern) in existing:
            continue
        rid = "R-" + secrets.token_hex(3)
        db.execute(
            "INSERT INTO rules(id, session_id, kind, target, pattern, description, waf_snippet, status, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (rid, session_id, r.kind, r.target, r.pattern, r.description[:300], waf_snippet(rid, r), "proposed", db.now_iso()),
        )
    rules = session_rules(session_id)
    await broadcast.publish("rule_proposed", {"session_id": session_id, "rules": rules})
    return rules


def _activate(rule: dict) -> None:
    with _lock:
        if any(r["id"] == rule["id"] for r in _applied):
            return
        if rule["kind"] == "regex":
            try:
                _compiled[rule["id"]] = re.compile(rule["pattern"])
            except re.error:
                log.warning("applied rule %s does not compile; skipped", rule["id"])
                return
        _applied.append(rule)


async def apply(rule_id: str, publish_stats: bool = True) -> dict | None:
    rule = db.query_one("SELECT * FROM rules WHERE id = ?", (rule_id,))
    if not rule:
        return None
    if rule["status"] != "applied":
        db.execute("UPDATE rules SET status = 'applied', applied_at = ? WHERE id = ?", (db.now_iso(), rule_id))
        rule = db.query_one("SELECT * FROM rules WHERE id = ?", (rule_id,))
    _activate(rule)
    await broadcast.publish("rule_applied", {"rule": rule})
    if publish_stats:
        await broadcast.publish_stats()
    return rule


async def seal(session_id: str) -> list[dict]:
    applied = []
    for r in session_rules(session_id):
        if r["status"] == "proposed":
            applied.append(await apply(r["id"], publish_stats=False))
    s = sessions.get(session_id)
    sessions.set_status(s, "sealed")
    await broadcast.publish("session_sealed", {"session_id": session_id})
    await broadcast.publish_stats()
    return applied


def load_applied() -> None:
    reset()
    for r in db.query("SELECT * FROM rules WHERE status = 'applied'"):
        _activate(r)


def reset() -> None:
    with _lock:
        _applied.clear()
        _compiled.clear()


# ---------------- enforcement ----------------
def check(ip: str, path: str, query: str, body: str, ua: str) -> dict | None:
    values = {"path": _variants(path), "query": _variants(query), "body": _variants(body), "user_agent": [ua or ""]}
    with _lock:
        rules = list(_applied)
    for r in rules:
        try:
            if r["kind"] == "ip_block":
                if ip == r["pattern"]:
                    return r
            else:
                rx = _compiled.get(r["id"])
                if rx and any(rx.search(v) for v in values.get(r["target"], []) if v):
                    return r
        except Exception as e:  # never let a rule crash the gateway
            log.warning("rule %s evaluation failed: %s", r.get("id"), e)
    return None
