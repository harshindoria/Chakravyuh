"""Mirage engine: handle(request_info, session) → MirageResponse | FileResult.

Routing table first (deterministic), then LLM, then Python-template fallbacks built from the world.
This module has NO code path that reads real.db or calls the real app.
"""
import asyncio
import html
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from backend.real_app import layout

from .. import db, llm
from ..config import ROOT_DIR, settings
from ..models import MirageResponse
from . import files, offline_data, prompts
from .world import get_or_create_world, world_json

log = logging.getLogger("chakravyuh.mirage")

CACHE_TTL = 60.0
_cache: dict[tuple, tuple[float, MirageResponse]] = {}
CSS_PATH = ROOT_DIR / "backend" / "static" / "portal.css"


@dataclass
class FileResult:
    content: bytes
    media_type: str
    filename: str | None = None
    status: int = 200


def reset() -> None:
    _cache.clear()


# ---------------- sanitising LLM HTML fragments ----------------
_BLOCK_TAGS = re.compile(r"<\s*(script|iframe|object|embed|style)\b[^>]*>.*?<\s*/\s*\1\s*>", re.I | re.S)
_SINGLE_TAGS = re.compile(r"<\s*/?\s*(script|iframe|object|embed|style|html|head|body|meta|link|base)\b[^>]*>", re.I)
_ON_ATTR = re.compile(r"\s+on[a-z]+\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", re.I)
_JS_URL = re.compile(r"(href|src|action)\s*=\s*([\"']?)\s*javascript:[^\"'\s>]*\2", re.I)


def sanitize_fragment(body: str) -> str:
    body = _BLOCK_TAGS.sub("", body)
    body = _SINGLE_TAGS.sub("", body)
    body = _ON_ATTR.sub("", body)
    body = _JS_URL.sub(r'\1="#"', body)
    return body


def _title_from(fragment: str, default: str) -> str:
    m = re.search(r"<h1[^>]*>(.*?)</h1>", fragment, re.I | re.S)
    t = re.sub(r"<[^>]+>", "", m.group(1)).strip() if m else ""
    return html.unescape(t)[:60] or default


def parse_llm_response(data: dict | None, user: str | None) -> MirageResponse | None:
    """Validate untrusted LLM output. Returns None (→ fallback) on any problem."""
    if not isinstance(data, dict):
        return None
    try:
        mr = MirageResponse(status=data.get("status"), content_type=data.get("content_type"), body=data.get("body"))
    except (ValidationError, TypeError, ValueError) as e:
        log.warning("LLM mirage response rejected: %s", str(e)[:200])
        return None
    if mr.content_type == "text/html":
        frag = sanitize_fragment(mr.body)
        page = layout.render_layout(_title_from(frag, "Portal"), frag, user)
        if len(page) > 20000:
            return None
        return MirageResponse(status=mr.status, content_type="text/html", body=page)
    if mr.content_type == "application/json":
        try:
            json.loads(mr.body)
        except ValueError:
            return None
    return mr


# ---------------- fallback pages (offline / LLM failure) ----------------
e = html.escape


def _employee_table(world: dict) -> str:
    rows = "".join(
        f"<tr><td>{x['id']}</td><td>{e(x['name'])}</td><td>{e(x['email'])}</td><td>{e(x['dept'])}</td><td>{e(x['role'])}</td></tr>"
        for x in world["employees"]
    )
    return f"<table><thead><tr><th>ID</th><th>Name</th><th>Email</th><th>Department</th><th>Role</th></tr></thead><tbody>{rows}</tbody></table>"


def _file_table(world: dict) -> str:
    rows = "".join(
        f"<tr><td><span class='badge'>{e(f['name'].rsplit('.', 1)[-1].upper())}</span> {e(f['name'])}</td>"
        f"<td>{e(f['title'])}</td><td><a href='/files/{e(f['id'])}/download'>Download</a></td></tr>"
        for f in world["files"]
    )
    return f"<table><thead><tr><th>File</th><th>Title</th><th></th></tr></thead><tbody>{rows}</tbody></table>"


def _page(title: str, frag: str, user: str | None, status: int = 200) -> MirageResponse:
    return MirageResponse(status=status, content_type="text/html", body=layout.render_layout(title, frag, user))


def _looks_injected(text: str) -> bool:
    return bool(re.search(r"('|\bunion\b|\bor\s+1\s*=\s*1|--|select\b)", text, re.I))


def fallback(method: str, path: str, query: str, world: dict, user: str | None) -> MirageResponse:
    p = path.rstrip("/").lower() or "/"
    if p == "/admin":
        tables = ", ".join(e(t) for t in world["fake_db"]["tables"])
        vendors = "".join(f"<tr><td>{a}</td><td>{e(b)}</td><td>{c}</td><td>{d}</td></tr>" for a, b, c, d in offline_data.FAKE_VENDORS)
        frag = (
            "<div class='card'><h1>Administration Console</h1><p class='muted'>Signed in as <b>portal_admin</b> · "
            f"last login {world.get('admin', {}).get('last_login_days', 2)} days ago from "
            f"{e(world.get('admin', {}).get('last_login_ip', '10.20.4.17'))}</p><div class='grid'>"
            f"<div class='tile'><b>{len(world['employees'])}</b><span class='muted'>Active staff accounts</span></div>"
            f"<div class='tile'><b>{len(offline_data.FAKE_VENDORS)}</b><span class='muted'>Approved vendors</span></div>"
            f"<div class='tile'><b>{len(world['files'])}</b><span class='muted'>Restricted files</span></div></div></div>"
            f"<div class='card'><h2>Staff accounts</h2>{_employee_table(world)}<p><a href='/admin/users'>Manage users &rarr;</a></p></div>"
            f"<div class='card'><h2>Restricted files</h2>{_file_table(world)}</div>"
            f"<div class='card'><h2>Vendors</h2><table><thead><tr><th>ID</th><th>Vendor</th><th>Status</th><th>Annual value</th></tr></thead><tbody>{vendors}</tbody></table>"
            f"<p class='muted'>Database tables: {tables}</p></div>"
        )
        return _page("Administration Console", frag, user)
    if p in ("/admin/users", "/admin/employees", "/users"):
        return _page("User Management", f"<div class='card'><h1>User Management</h1>{_employee_table(world)}</div>", user)
    if p in ("/files", "/admin/files", "/documents"):
        return _page("Files", f"<div class='card'><h1>Document Repository</h1><p class='muted'>Restricted — internal use only.</p>{_file_table(world)}</div>", user)
    if p in ("/records", "/search"):
        rows = "".join(f"<tr><td>{a}</td><td>{e(b)}</td><td>{e(c)}</td><td>{d}</td></tr>" for a, b, c, d in offline_data.FAKE_PARTS)
        if _looks_injected(query):  # make the injection look like it "worked": dump fake users
            rows += "".join(f"<tr><td>USR-{x['id']:03d}</td><td>{e(x['email'])}</td><td>{e(x['name'])}</td><td>{e(x['role'])}</td></tr>" for x in world["employees"])
        frag = (f"<div class='card'><h1>Part Records</h1><form class='inline' method='get' action='/search'>"
                f"<input type='search' name='q' value='' placeholder='Part number, description or supplier'><button type='submit'>Search</button></form>"
                f"<table><thead><tr><th>Part No.</th><th>Description</th><th>Supplier</th><th>Qty</th></tr></thead><tbody>{rows}</tbody></table></div>")
        return _page("Records", frag, user)
    if p.startswith("/api"):
        body = json.dumps({"status": "ok", "count": len(world["employees"]), "data": world["employees"]})
        return MirageResponse(status=200, content_type="application/json", body=body)
    if re.match(r"^/(phpmyadmin|\.git|server-status|actuator|console|config|backup|wp-admin|wp-login\.php|administrator)", p):
        return _page("Access denied", "<div class='card'><h1>403 — Access denied</h1><p>You do not have permission to access this resource.</p></div>", user, 403)
    return _page("Not found", f"<div class='card'><h1>404 — Page not found</h1><p>The page <code>{e(path[:120])}</code> does not exist.</p><p><a href='/'>Return to home</a></p></div>", user, 404)


# ---------------- deterministic routing ----------------
_FILE_ROUTE = re.compile(r"^/(documents/[^/]+/download|files/.+)$", re.I)
_FILE_EXT = re.compile(r"\.(pdf|txt|csv|env)$", re.I)


def _find_file(path: str, world: dict) -> dict:
    parts = [x for x in path.split("/") if x]
    by_id = {f["id"]: f for f in world["files"]}
    by_name = {f["name"].lower(): f for f in world["files"]}
    for part in parts:
        if part in by_id:
            return by_id[part]
        if part.lower() in by_name:
            return by_name[part.lower()]
        if part.isdigit() and 1 <= int(part) <= len(world["files"]):
            return world["files"][int(part) - 1]
    name = parts[-1] if parts else "document.pdf"
    return {"id": "x", "name": name[:80], "title": name.rsplit(".", 1)[0].replace("_", " ")[:80]}


async def _pdf_paragraphs(entry: dict, world: dict) -> list[str] | None:
    if not settings.llm_enabled_for("mirage"):
        return None
    data = await llm.generate_json(
        prompts.PDF_TEXT_SYSTEM,
        prompts.PDF_TEXT_USER.format(company=world["company"], title=entry["title"], name=entry["name"]),
        "", min(2.5, settings.LLM_TIMEOUT_SECONDS),
    )
    try:
        paras = [str(x)[:700] for x in data["paragraphs"]][:6]
        return paras if len(paras) >= 2 else None
    except Exception:
        return None


async def serve_file(path: str, world: dict, session_id: str, base: str | None = None) -> FileResult:
    entry = _find_file(path, world)
    name = entry["name"]
    low = name.lower()
    if low.endswith(".csv"):
        return FileResult(files.make_csv(world), "text/csv", name)
    if low.endswith((".txt", ".env")) or name.startswith("."):
        return FileResult(files.make_env_file(world, session_id, label=name, base=base), "text/plain", name)
    if not low.endswith(".pdf"):
        name = entry["name"] = name + ".pdf"
    try:
        paras = await _pdf_paragraphs(entry, world)
        return FileResult(files.make_pdf(entry, world, session_id, paras, base=base), "application/pdf", name)
    except Exception as ex:
        log.warning("PDF generation failed (%s) — serving text fallback", ex)
        return FileResult(files.make_text_fallback(entry, world, session_id, base=base), "text/plain", name.rsplit(".", 1)[0] + ".txt")


def _history(session_id: str) -> list[dict]:
    rows = db.query(
        "SELECT method, path, query, response_status FROM events WHERE session_id = ? AND routed_to = 'mirage'"
        " ORDER BY id DESC LIMIT 8", (session_id,)
    )
    return [{"method": r["method"], "path": r["path"], "query": (r["query"] or "")[:200], "status": r["response_status"]}
            for r in reversed(rows)]


async def handle(request_info: dict, session) -> MirageResponse | FileResult:
    method = request_info["method"].upper()
    path = request_info["path"]
    query = request_info.get("query", "") or ""
    body = request_info.get("body_text", "") or ""
    cookies = request_info.get("cookies", {}) or {}
    logged_in = bool(cookies.get("mirage_sid"))
    user = "portal_admin" if logged_in else None
    p = path.rstrip("/").lower() or "/"

    if p == "/static/portal.css":
        return FileResult(CSS_PATH.read_bytes(), "text/css")

    world = await get_or_create_world(session.id)

    if _FILE_ROUTE.match(path) or _FILE_EXT.search(path):
        return await serve_file(path, world, session.id, request_info.get("canary_base"))

    if p == "/login" and method == "POST":
        sid = secrets.token_hex(16)
        frag = ("<div class='card'><h1>Sign-in successful</h1><div class='alert info'>Welcome back, portal_admin. "
                "Redirecting to the administration console…</div><p><a href='/admin'>Continue to /admin &rarr;</a></p></div>")
        page = layout.render_layout("Signed in", frag, "portal_admin").replace(
            "<head>", "<head>\n  <meta http-equiv=\"refresh\" content=\"1;url=/admin\">", 1)
        return MirageResponse(status=200, content_type="text/html", body=page, set_cookie={"mirage_sid": sid})
    if p == "/" and method == "GET":
        return MirageResponse(status=200, content_type="text/html", body=layout.render("home.html", title="Home", user=user))
    if p == "/login" and method == "GET":
        return MirageResponse(status=200, content_type="text/html",
                              body=layout.render("login.html", title="Sign in", error=None, user=user))
    if p.startswith("/admin") and not logged_in:
        frag = ("<div class='card'><h1>Administration Console</h1><div class='alert error'>Your session has expired. "
                "Please sign in again.</div><form class='stack' method='post' action='/login'>"
                "<label>Username</label><input type='text' name='username'><label>Password</label>"
                "<input type='password' name='password'><button type='submit'>Sign in</button></form></div>")
        return _page("Administration Console", frag, None, 200)

    key = (session.id, method, path, query, logged_in)
    hit = _cache.get(key)
    if hit and time.monotonic() - hit[0] < CACHE_TTL:
        return hit[1]

    resp = None
    if settings.llm_enabled_for("mirage"):
        user_prompt = prompts.MIRAGE_USER.format(
            world_json=world_json(world), history_json=json.dumps(_history(session.id)),
            method=method, path=path[:500], query=query[:1000], body=body[:2000],
        )
        data = await llm.generate_json(prompts.MIRAGE_SYSTEM.format(company=world["company"]), user_prompt,
                                       prompts.MIRAGE_SCHEMA_HINT, settings.LLM_TIMEOUT_SECONDS)
        resp = parse_llm_response(data, user)
    if resp is None:
        resp = fallback(method, path, query, world, user)
    _cache[key] = (time.monotonic(), resp)
    return resp
