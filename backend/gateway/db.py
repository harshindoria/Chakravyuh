"""Plain sqlite3 helper. WAL mode, one shared connection, a module-level lock around writes."""
import sqlite3
import threading
from datetime import datetime, timezone

from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY,
  client_ip TEXT NOT NULL,
  user_agent TEXT,
  first_seen TEXT NOT NULL,
  diverted_at TEXT,
  status TEXT NOT NULL,
  risk_score INTEGER DEFAULT 0,
  severity TEXT DEFAULT 'low',
  analysis_json TEXT,
  world_json TEXT,
  analysis_source TEXT
);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  method TEXT, path TEXT, query TEXT,
  body_preview TEXT,
  headers_json TEXT,
  routed_to TEXT NOT NULL,
  classification_json TEXT,
  response_status INTEGER,
  response_preview TEXT
);
CREATE TABLE IF NOT EXISTS canary_tokens(
  token TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS canary_hits(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token TEXT NOT NULL,
  session_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  source_ip TEXT, user_agent TEXT
);
CREATE TABLE IF NOT EXISTS rules(
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  target TEXT NOT NULL,
  pattern TEXT NOT NULL,
  description TEXT NOT NULL,
  waf_snippet TEXT,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  applied_at TEXT
);
CREATE TABLE IF NOT EXISTS reports(
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  report_json TEXT NOT NULL,
  pdf_path TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
"""

TABLES = ["sessions", "events", "canary_tokens", "canary_hits", "rules", "reports"]

write_lock = threading.Lock()
_conn: sqlite3.Connection | None = None


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def get_conn() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        init_db()
    return _conn


def init_db(path: str | None = None) -> sqlite3.Connection:
    """Open (or re-open) the DB and create all tables. `path` override is used by tests."""
    global _conn
    if _conn is not None:
        try:
            _conn.close()
        except Exception:
            pass
    db_file = path or str(settings.db_path)
    _conn = sqlite3.connect(db_file, check_same_thread=False)
    _conn.row_factory = sqlite3.Row
    with write_lock:
        _conn.execute("PRAGMA journal_mode=WAL")
        _conn.executescript(SCHEMA)
        cols = {r[1] for r in _conn.execute("PRAGMA table_info(sessions)").fetchall()}
        if "analysis_source" not in cols:  # databases created before this column existed
            _conn.execute("ALTER TABLE sessions ADD COLUMN analysis_source TEXT")
        _conn.commit()
    return _conn


def execute(sql: str, params: tuple | list = ()) -> sqlite3.Cursor:
    conn = get_conn()
    with write_lock:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur


def query(sql: str, params: tuple | list = ()) -> list[dict]:
    conn = get_conn()
    with write_lock:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def query_one(sql: str, params: tuple | list = ()) -> dict | None:
    rows = query(sql, params)
    return rows[0] if rows else None


def wipe_all() -> None:
    conn = get_conn()
    with write_lock:
        for t in TABLES:
            conn.execute(f"DELETE FROM {t}")
        conn.commit()


# ---------- event helpers (shared by gatekeeper, soc_api, closer) ----------
import json as _json

EVENT_HEADER_KEYS = ("user-agent", "referer", "content-type", "x-forwarded-for")


def event_from_row(r: dict) -> dict:
    return {
        "id": r["id"],
        "session_id": r["session_id"],
        "ts": r["ts"],
        "method": r["method"],
        "path": r["path"],
        "query": r["query"],
        "body_preview": r["body_preview"],
        "headers": _json.loads(r["headers_json"]) if r.get("headers_json") else {},
        "routed_to": r["routed_to"],
        "classification": _json.loads(r["classification_json"]) if r.get("classification_json") else None,
        "response_status": r["response_status"],
        "response_preview": r["response_preview"],
    }


def insert_event(session_id: str, method: str, path: str, query: str, body_text: str, headers: dict,
                 routed_to: str, classification: dict | None, response_status: int, response_preview: str) -> dict:
    hdrs = {k: v for k, v in ((k.lower(), v) for k, v in headers.items()) if k in EVENT_HEADER_KEYS}
    ts = now_iso()
    cur = execute(
        "INSERT INTO events(session_id, ts, method, path, query, body_preview, headers_json, routed_to,"
        " classification_json, response_status, response_preview) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (session_id, ts, method, path, query, (body_text or "")[:2000], _json.dumps(hdrs), routed_to,
         _json.dumps(classification) if classification is not None else None, response_status,
         (response_preview or "")[:1000]),
    )
    return event_from_row(query_one("SELECT * FROM events WHERE id = ?", (cur.lastrowid,)))


def get_stats() -> dict:
    one = lambda sql: (query_one(sql) or {}).get("n", 0) or 0  # noqa: E731
    return {
        "total_requests": one("SELECT COUNT(*) AS n FROM events"),
        "diverted_sessions": one("SELECT COUNT(*) AS n FROM sessions WHERE diverted_at IS NOT NULL"),
        "blocked_requests": one("SELECT COUNT(*) AS n FROM events WHERE routed_to = 'blocked'"),
        "canary_hits": one("SELECT COUNT(*) AS n FROM canary_hits"),
        "rules_applied": one("SELECT COUNT(*) AS n FROM rules WHERE status = 'applied'"),
    }
