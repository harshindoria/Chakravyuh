"""The 'real' vendor portal (port 8001) that the Gatekeeper protects.

Run: uvicorn backend.real_app.main:app --port 8001
All SQL is parameterised.
"""
import io
import secrets
import sqlite3
import textwrap
from contextlib import asynccontextmanager

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

from backend.gateway.config import ROOT_DIR, settings
from backend.real_app import layout
from backend.real_app.seed import REAL_DB, seed, verify_password

SESSIONS: dict[str, str] = {}  # real_sid -> username (in memory, demo only)


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not REAL_DB.exists():
        seed()
    yield


app = FastAPI(title="Vendor Portal", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=str(ROOT_DIR / "backend" / "static")), name="static")


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(REAL_DB)
    conn.row_factory = sqlite3.Row
    return conn


def current_user(request: Request) -> str | None:
    return SESSIONS.get(request.cookies.get("real_sid", ""))


def page(template: str, request: Request, status: int = 200, **ctx) -> HTMLResponse:
    return HTMLResponse(layout.render(template, user=current_user(request), **ctx), status_code=status)


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return page("home.html", request, title="Home")


@app.get("/login", response_class=HTMLResponse)
async def login_form(request: Request):
    return page("login.html", request, title="Sign in", error=None)


@app.post("/login")
async def login(request: Request, username: str = Form(""), password: str = Form("")):
    with db() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE username = ?", (username,)).fetchone()
    if row is None or not verify_password(password, row["password_hash"]):
        return page("login.html", request, status=401, title="Sign in", error="Invalid username or password.")
    sid = secrets.token_urlsafe(24)
    SESSIONS[sid] = username
    resp = RedirectResponse("/records", status_code=303)
    resp.set_cookie("real_sid", sid, httponly=True, samesite="lax")
    return resp


def _require_login(request: Request):
    return None if current_user(request) else RedirectResponse("/login", status_code=303)


@app.get("/records", response_class=HTMLResponse)
async def records(request: Request):
    if (r := _require_login(request)) is not None:
        return r
    with db() as conn:
        rows = conn.execute("SELECT * FROM records ORDER BY id").fetchall()
    return page("search.html", request, title="Records", heading="Part Records", rows=rows, q="")


@app.get("/search", response_class=HTMLResponse)
async def search(request: Request, q: str = ""):
    if (r := _require_login(request)) is not None:
        return r
    rows = []
    if q:
        like = f"%{q}%"
        with db() as conn:
            rows = conn.execute(
                "SELECT * FROM records WHERE part_no LIKE ? OR description LIKE ? OR supplier LIKE ? ORDER BY id",
                (like, like, like),
            ).fetchall()
    return page("search.html", request, title="Search", heading="Search Parts", rows=rows, q=q)


@app.get("/documents", response_class=HTMLResponse)
async def documents(request: Request):
    if (r := _require_login(request)) is not None:
        return r
    with db() as conn:
        docs = conn.execute("SELECT id, title, filename FROM documents ORDER BY id").fetchall()
    return page("docs.html", request, title="Documents", docs=docs)


def _simple_pdf(title: str, text: str) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4
    c.setFont("Helvetica-Bold", 16)
    c.drawString(60, h - 80, title)
    c.setFont("Helvetica", 10)
    c.drawString(60, h - 100, settings.COMPANY_NAME)
    c.setFont("Helvetica", 11)
    y = h - 140
    for line in textwrap.wrap(text, 90):
        c.drawString(60, y, line)
        y -= 16
    c.setFont("Helvetica-Oblique", 8)
    c.drawString(60, 40, f"{settings.COMPANY_NAME} — published vendor document")
    c.showPage()
    c.save()
    return buf.getvalue()


@app.get("/documents/{doc_id}/download")
async def download(request: Request, doc_id: int):
    if (r := _require_login(request)) is not None:
        return r
    with db() as conn:
        d = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if d is None:
        return page("base.html", request, status=404, title="Not found", body_html="<div class='card'><h1>Document not found</h1></div>")
    return Response(
        _simple_pdf(d["title"], d["content_text"]),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{d["filename"]}"'},
    )


@app.get("/health")
async def health():
    return {"ok": True}
