"""Session identity + diversion state. In-memory cache, persisted in the `sessions` table."""
import ipaddress
import json
import threading
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Request

from . import db
from .config import settings

COOKIE = "ck_sid"
IP_STICKY_WINDOW = timedelta(minutes=60)


@dataclass
class Session:
    id: str
    client_ip: str
    user_agent: str
    first_seen: str
    diverted_at: str | None = None
    status: str = "normal"  # normal | diverted | sealed
    risk_score: int = 0
    severity: str = "low"

    @property
    def is_diverted(self) -> bool:
        return self.status in ("diverted", "sealed")


_cache: dict[str, Session] = {}
_lock = threading.Lock()


def reset() -> None:
    with _lock:
        _cache.clear()


def _valid(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def get_client_ip(request: Request) -> str:
    from .auth import token_ok

    # simulators fake attacker IPs: allowed on localhost demos, or with the SOC token in public deployments
    demo_ip = request.headers.get("x-demo-client-ip", "").strip()
    if demo_ip and (settings.DEMO_MODE or token_ok(request.headers.get("x-soc-token"))):
        return demo_ip[:64]
    header = settings.CLIENT_IP_HEADER.strip().lower()
    if header == "x-forwarded-for":
        parts = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
        if parts:
            ip = parts[-max(1, settings.XFF_TRUSTED_HOPS)] if len(parts) >= settings.XFF_TRUSTED_HOPS else parts[0]
            if _valid(ip):
                return ip
    elif header:
        ip = request.headers.get(header, "").strip()
        if _valid(ip):
            return ip
    return request.client.host if request.client else "unknown"


def _from_row(r: dict) -> Session:
    return Session(id=r["id"], client_ip=r["client_ip"], user_agent=r["user_agent"] or "", first_seen=r["first_seen"],
                   diverted_at=r["diverted_at"], status=r["status"], risk_score=r["risk_score"] or 0,
                   severity=r["severity"] or "low")


def get(session_id: str) -> Session | None:
    with _lock:
        s = _cache.get(session_id)
    if s:
        return s
    row = db.query_one("SELECT * FROM sessions WHERE id = ?", (session_id,))
    if not row:
        return None
    s = _from_row(row)
    with _lock:
        _cache[s.id] = s
    return s


def _recent_diverted_for_ip(ip: str) -> Session | None:
    cutoff = (datetime.now(timezone.utc) - IP_STICKY_WINDOW).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    row = db.query_one(
        "SELECT id FROM sessions WHERE client_ip = ? AND diverted_at IS NOT NULL AND diverted_at >= ?"
        " ORDER BY diverted_at DESC LIMIT 1",
        (ip, cutoff),
    )
    return get(row["id"]) if row else None


def resolve(request: Request, ip: str, ua: str) -> Session:
    """cookie ck_sid → (ip, ua) lookup → new. An IP with a recently diverted session always maps to it."""
    s = None
    sid = request.cookies.get(COOKIE, "")
    if sid and len(sid) == 32:
        s = get(sid)
    if s is None or not s.is_diverted:
        recent = _recent_diverted_for_ip(ip)
        if recent:
            return recent
    if s:
        return s
    row = db.query_one(
        "SELECT id FROM sessions WHERE client_ip = ? AND user_agent = ? ORDER BY first_seen DESC LIMIT 1", (ip, ua)
    )
    if row and (s := get(row["id"])):
        return s
    s = Session(id=uuid.uuid4().hex, client_ip=ip, user_agent=ua[:500], first_seen=db.now_iso())
    db.execute(
        "INSERT INTO sessions(id, client_ip, user_agent, first_seen, status, risk_score, severity) VALUES (?,?,?,?,?,?,?)",
        (s.id, s.client_ip, s.user_agent, s.first_seen, s.status, s.risk_score, s.severity),
    )
    with _lock:
        _cache[s.id] = s
    return s


def mark_diverted(s: Session) -> bool:
    """Returns True if this call newly diverted the session."""
    if s.is_diverted:
        return False
    s.status = "diverted"
    s.diverted_at = db.now_iso()
    db.execute("UPDATE sessions SET status = ?, diverted_at = ? WHERE id = ?", (s.status, s.diverted_at, s.id))
    return True


def set_status(s: Session, status: str) -> None:
    s.status = status
    db.execute("UPDATE sessions SET status = ? WHERE id = ?", (status, s.id))


def save_analysis(s: Session, analysis: dict, source: str = "rules") -> None:
    """source: 'ai' | 'ai+rules' (AI narrative, facts refreshed by rules) | 'rules'."""
    s.risk_score = int(analysis.get("risk_score", 0))
    s.severity = analysis.get("severity", "low")
    db.execute(
        "UPDATE sessions SET analysis_json = ?, risk_score = ?, severity = ?, analysis_source = ? WHERE id = ?",
        (json.dumps(analysis), s.risk_score, s.severity, source, s.id),
    )


def is_trusted(ip: str) -> bool:
    """IPs/CIDRs in TRUSTED_IPS are never diverted (e.g. the company's own admins / office VPN)."""
    nets = settings.trusted_networks
    if not nets:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def get_world(session_id: str) -> dict | None:
    row = db.query_one("SELECT world_json FROM sessions WHERE id = ?", (session_id,))
    return json.loads(row["world_json"]) if row and row["world_json"] else None


def save_world(session_id: str, world: dict) -> None:
    db.execute("UPDATE sessions SET world_json = ? WHERE id = ?", (json.dumps(world), session_id))


def to_dict(s: Session) -> dict:
    return asdict(s)
