"""Detective: LLM analysis of a diverted session + rule-based fallback + debounced background trigger."""
import asyncio
import json
import logging
import re
import time

from pydantic import ValidationError

from .. import broadcast, db, llm, sessions
from ..config import settings
from ..classifier import _decode
from ..models import AnalysisResult, RecommendedRule, TacticItem
from ..closer import prompts as closer_prompts
from ..closer.rules import build_safe_rules, malicious_samples
from . import mitre, prompts

log = logging.getLogger("chakravyuh.detective")

DEBOUNCE = 3.0
_last_run: dict[str, float] = {}
_event_counter: dict[str, int] = {}
_tasks: dict[str, asyncio.Task] = {}
runs: dict[str, int] = {}  # analyses executed per session (for logs/tests)
_ai_cache: dict[str, AnalysisResult] = {}  # last good AI analysis per session
_last_ai_attempt: dict[str, float] = {}
_ai_event_mark: dict[str, int] = {}  # event counter when the last AI attempt started

CRED_FILES = re.compile(r"credential|\.env|secret|password", re.I)


def reset() -> None:
    for t in _tasks.values():
        t.cancel()
    _tasks.clear()
    _last_run.clear()
    _event_counter.clear()
    runs.clear()
    _ai_cache.clear()
    _last_ai_attempt.clear()
    _ai_event_mark.clear()


def severity_for(score: int) -> str:
    return "low" if score < 35 else "medium" if score < 60 else "high" if score < 80 else "critical"


# ---------------- facts from the DB (never from the LLM) ----------------
def gather_facts(session_id: str) -> dict:
    s = db.query_one("SELECT * FROM sessions WHERE id = ?", (session_id,))
    events = db.query("SELECT * FROM events WHERE session_id = ? ORDER BY id", (session_id,))
    cats: list[str] = []
    max_score = 0
    uas: list[str] = []
    paths: list[str] = []
    files: list[str] = []
    payloads: list[str] = []
    for e in events:
        cls = json.loads(e["classification_json"]) if e["classification_json"] else {}
        for c in cls.get("categories", []):
            if c not in cats:
                cats.append(c)
        max_score = max(max_score, cls.get("score", 0))
        ua = json.loads(e["headers_json"] or "{}").get("user-agent", "")
        if ua and ua not in uas:
            uas.append(ua)
        if e["routed_to"] == "mirage" and e["path"] not in paths:
            paths.append(e["path"])
        m = re.match(r"^\[file ([^\]]+)\]", e["response_preview"] or "")
        if m and m.group(1) not in files:
            files.append(m.group(1))
        if cls.get("categories") and (e["query"] or e["body_preview"]):
            pl = _decode(e["query"] or e["body_preview"])[:120]
            if pl not in payloads:
                payloads.append(pl)
    hits = db.query(
        "SELECT h.ts, h.source_ip, h.user_agent, t.label FROM canary_hits h LEFT JOIN canary_tokens t ON t.token = h.token"
        " WHERE h.session_id = ? ORDER BY h.id", (session_id,))
    return {"session": s, "events": events, "categories": cats, "max_score": max_score, "user_agents": uas,
            "paths": paths, "files": files, "payloads": payloads, "canary_hits": hits}


def tools_from_uas(uas: list[str]) -> list[str]:
    tools = []
    known = [("sqlmap", "sqlmap"), ("nikto", "Nikto"), ("nmap", "Nmap"), ("gobuster", "Gobuster"), ("dirbuster", "DirBuster"),
             ("wfuzz", "wfuzz"), ("hydra", "Hydra"), ("masscan", "masscan"), ("nuclei", "Nuclei"), ("burp", "Burp Suite"),
             ("curl", "curl"), ("python-requests", "python-requests"), ("wget", "wget"), ("go-http-client", "Go HTTP client")]
    for ua in uas:
        low = ua.lower()
        matched = False
        for key, name in known:
            if key in low:
                m = re.search(re.escape(key) + r"/([\w.\-]+)", low)
                label = f"{name} {m.group(1)}" if m else name
                if label not in tools:
                    tools.append(label)
                matched = True
        if not matched and "mozilla" in low:
            if "Web browser (manual exploration)" not in tools:
                tools.append("Web browser (manual exploration)")
    return tools or ["Unknown HTTP client"]


def fallback_analysis(f: dict) -> AnalysisResult:
    s = f["session"]
    cats, files, hits = f["categories"], f["files"], f["canary_hits"]
    cred = any(CRED_FILES.search(x) for x in files)
    tactics = mitre.tactics_for(cats, downloaded_files=bool(files), credential_access=cred)
    risk = min(100, f["max_score"] + 10 * len(cats) + (15 if files else 0) + (20 if hits else 0))
    nice = {"sqli": "SQL injection", "path_traversal": "path traversal", "xss": "cross-site scripting",
            "cmd_injection": "command injection", "recon_paths": "sensitive-path reconnaissance",
            "scanner_ua": "automated scanning", "bruteforce": "credential brute force", "recon_burst": "directory brute forcing"}
    attempted = ", ".join(nice.get(c, c) for c in cats) or "suspicious requests"
    n = len(f["events"])
    summary = (f"Attacker {s['client_ip']} sent {n} request{'' if n == 1 else 's'} and was diverted to the deception environment "
               f"at {s['diverted_at'] or s['first_seen']} after {attempted}. ")
    if files:
        summary += f"They downloaded {len(files)} decoy file(s): {', '.join(files)}. "
    if hits:
        summary += f"A canary token fired {len(hits)} time(s), indicating the stolen file was opened off-site."
    if "sqli" in cats or "bruteforce" in cats:
        intent = "Gain unauthorised administrative access to the vendor portal and exfiltrate vendor and employee data."
    elif "path_traversal" in cats or "cmd_injection" in cats:
        intent = "Read sensitive server files or execute commands on the vendor portal host."
    else:
        intent = "Map the vendor portal's attack surface to find an exploitable entry point."
    if cred:
        nxt = "Reuse the harvested (decoy) credentials such as DB_PASSWORD / ADMIN_PASSWORD against internal services or remote access."
    elif files:
        nxt = "Exfiltrate further documents and look for credentials or contract data to monetise."
    elif "sqli" in cats:
        nxt = "Escalate the SQL injection to enumerate database tables (users, vendors, contracts) and dump credentials."
    else:
        nxt = "Continue directory and parameter enumeration to find a vulnerable endpoint."
    assets = [p for p in f["paths"] if p not in ("/static/portal.css",)][:15] + [x for x in files if x not in f["paths"]]
    iocs = [s["client_ip"]] + f["user_agents"][:3] + f["payloads"][:5] + files + \
        [f"canary source {h['source_ip']}" for h in hits if h["source_ip"] and h["source_ip"] != s["client_ip"]]
    rules = [RecommendedRule(kind="ip_block", target="ip", pattern=s["client_ip"], description=f"Block attacker IP {s['client_ip']}")]
    safe = build_safe_rules(malicious_samples(s["id"]))
    rules.extend(safe[:2])
    return AnalysisResult(
        summary=summary.strip(), intent=intent, tactics=tactics, tools_guess=tools_from_uas(f["user_agents"]),
        assets_targeted=assets, iocs=list(dict.fromkeys(iocs)), risk_score=risk, severity=severity_for(risk),
        next_likely_step=nxt, recommended_rules=rules,
        code_fix_suggestion=closer_prompts.CODE_FIX_SQLI if "sqli" in cats else closer_prompts.CODE_FIX_GENERIC,
    )


def post_process(a: AnalysisResult, f: dict) -> AnalysisResult:
    risk = max(0, min(100, int(a.risk_score)))
    tactics = [t for t in a.tactics if re.fullmatch(r"T\d{4}(\.\d{3})?", t.mitre_id)]
    if f["categories"] and not tactics:
        tactics = mitre.tactics_for(f["categories"], bool(f["files"]))
    tactics = sorted({t.mitre_id: t for t in tactics}.values(), key=lambda t: mitre.order_key(t.mitre_id))
    code_fix = a.code_fix_suggestion or (closer_prompts.CODE_FIX_SQLI if "sqli" in f["categories"] else closer_prompts.CODE_FIX_GENERIC)
    return a.model_copy(update={"risk_score": risk, "severity": severity_for(risk), "tactics": tactics,
                                "code_fix_suggestion": code_fix})


def transcript(f: dict) -> str:
    lines = []
    for e in f["events"][-40:]:
        cls = json.loads(e["classification_json"]) if e["classification_json"] else {}
        q = f"?{e['query'][:200]}" if e["query"] else ""
        body = f" body={e['body_preview'][:200]!r}" if e["body_preview"] else ""
        tags = f" [{','.join(cls.get('categories', []))}]" if cls.get("categories") else ""
        lines.append(f"{e['ts']} {e['method']} {e['path'][:200]}{q}{body} -> {e['response_status']} {e['routed_to']}{tags}")
    return "\n".join(lines)


def _merge(ai: AnalysisResult, fresh: AnalysisResult) -> AnalysisResult:
    """Keep the last AI narrative, refresh the facts from the rule-based analysis (no extra LLM call)."""
    def union(a, b):
        return list(dict.fromkeys([*a, *b]))
    tactics = {t.mitre_id: t for t in [*ai.tactics, *fresh.tactics]}
    risk = max(ai.risk_score, fresh.risk_score)
    rules = {(r.kind, r.target, r.pattern): r for r in [*ai.recommended_rules, *fresh.recommended_rules]}
    return ai.model_copy(update={
        "tactics": sorted(tactics.values(), key=lambda t: mitre.order_key(t.mitre_id)),
        "tools_guess": union(ai.tools_guess, fresh.tools_guess),
        "assets_targeted": union(ai.assets_targeted, fresh.assets_targeted),
        "iocs": union(ai.iocs, fresh.iocs),
        "risk_score": risk, "severity": severity_for(risk),
        "recommended_rules": list(rules.values()),
    })


def _ai_due(session_id: str) -> bool:
    return (settings.llm_enabled_for("detective")
            and time.monotonic() - _last_ai_attempt.get(session_id, -1e9) >= settings.DETECTIVE_LLM_MIN_INTERVAL)


async def analyze_session(session_id: str, allow_ai: bool = True) -> tuple[AnalysisResult, str]:
    """Returns (analysis, source) with source 'ai' | 'ai+rules' | 'rules'."""
    f = gather_facts(session_id)
    s = f["session"]
    rules_based = post_process(fallback_analysis(f), f)
    if allow_ai and _ai_due(session_id):
        _last_ai_attempt[session_id] = time.monotonic()
        _ai_event_mark[session_id] = _event_counter.get(session_id, 0)
        user = prompts.DETECTIVE_USER.format(
            ip=s["client_ip"], ua=(s["user_agent"] or "")[:300], categories=", ".join(f["categories"]) or "none",
            canary_hits=json.dumps([{"label": h["label"], "ts": h["ts"], "source_ip": h["source_ip"]} for h in f["canary_hits"]]),
            transcript="<transcript>\n" + transcript(f) + "\n</transcript>",
        )
        data = await llm.generate_json(prompts.DETECTIVE_SYSTEM, user, "", settings.DETECTIVE_TIMEOUT_SECONDS)
        if data is not None:
            try:
                ai = post_process(AnalysisResult.model_validate(data), f)
                _ai_cache[session_id] = ai
                return _merge(ai, rules_based), "ai"
            except ValidationError as e:
                log.warning("LLM analysis rejected: %s", str(e)[:200])
    if session_id in _ai_cache:
        return _merge(_ai_cache[session_id], rules_based), "ai+rules"
    return rules_based, "rules"


async def _publish(session_id: str, a: AnalysisResult, source: str) -> None:
    sessions.save_analysis(sessions.get(session_id), a.model_dump(), source)
    await broadcast.publish("analysis_update", {"session_id": session_id, "analysis": a.model_dump(), "source": source})


async def run_and_publish(session_id: str) -> AnalysisResult:
    if _ai_due(session_id):
        # the AI call can take seconds: show the instant rule-based view first, then replace it
        await _publish(session_id, *(await analyze_session(session_id, allow_ai=False)))
    a, source = await analyze_session(session_id)
    s = sessions.get(session_id)
    sessions.save_analysis(s, a.model_dump(), source)
    runs[session_id] = runs.get(session_id, 0) + 1
    log.info("analysis #%d for session %s: risk=%d severity=%s source=%s (LLM calls so far: %d)",
             runs[session_id], session_id[:8], a.risk_score, a.severity, source, llm.calls_made)
    await broadcast.publish("analysis_update", {"session_id": session_id, "analysis": a.model_dump(), "source": source})
    await broadcast.publish_stats()
    return a


async def _debounced(session_id: str) -> None:
    try:
        while True:
            # 1) fast rule-based updates: at most one per 3 s, plus a trailing run after the last event
            while True:
                wait = _last_run.get(session_id, 0) + DEBOUNCE - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                seen = _event_counter.get(session_id, 0)
                try:
                    await run_and_publish(session_id)
                except Exception as e:  # never crash a background task
                    log.exception("analysis failed for %s: %s", session_id[:8], e)
                _last_run[session_id] = time.monotonic()
                await asyncio.sleep(DEBOUNCE)
                if _event_counter.get(session_id, 0) == seen:
                    break
            # 2) one final AI refresh if events arrived after the last AI attempt (respects the per-session interval)
            if not settings.llm_enabled_for("detective") or \
                    _ai_event_mark.get(session_id, -1) >= _event_counter.get(session_id, 0):
                break
            gap = _last_ai_attempt.get(session_id, -1e9) + settings.DETECTIVE_LLM_MIN_INTERVAL - time.monotonic()
            if gap > 0:
                await asyncio.sleep(gap)
            before = _event_counter.get(session_id, 0)
            try:
                await run_and_publish(session_id)
            except Exception as e:
                log.exception("final analysis failed for %s: %s", session_id[:8], e)
            _last_run[session_id] = time.monotonic()
            if _event_counter.get(session_id, 0) == before:
                break
    finally:
        _tasks.pop(session_id, None)


def schedule(session_id: str) -> None:
    """Called after every mirage event / canary hit. At most one analysis per 3 s per session."""
    _event_counter[session_id] = _event_counter.get(session_id, 0) + 1
    t = _tasks.get(session_id)
    if t is None or t.done():
        try:
            _tasks[session_id] = asyncio.get_running_loop().create_task(_debounced(session_id))
        except RuntimeError:
            log.warning("no running loop; analysis not scheduled")
