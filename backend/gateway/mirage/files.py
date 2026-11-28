"""Fake file generators (PDF / env-style credentials / CSV). Every PDF/env carries a canary token."""
import csv
import io
import logging
import secrets
import string
import textwrap

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

from .. import canary
from ..config import settings
from . import offline_data

log = logging.getLogger("chakravyuh.mirage.files")


def _rand(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def canary_url(token: str, suffix: str = "", base: str | None = None) -> str:
    base = base or settings.CANARY_BASE_URL
    if base.strip().lower() == "auto":
        base = "http://localhost:8000/c"
    return f"{base.rstrip('/')}/{token}{suffix}"


def template_paragraphs(file_entry: dict, world: dict) -> list[str]:
    paras = offline_data.PDF_PARAGRAPHS.get(file_entry["name"], offline_data.DEFAULT_PDF_PARAGRAPHS)
    return [p.format(company=world.get("company", settings.COMPANY_NAME)) for p in paras]


def make_pdf(file_entry: dict, world: dict, session_id: str, paragraphs: list[str] | None = None,
             base: str | None = None) -> bytes:
    token = canary.create_token(session_id, "pdf", file_entry["name"])
    url = canary_url(token, ".pdf", base)
    company = world.get("company", settings.COMPANY_NAME)
    paragraphs = paragraphs or template_paragraphs(file_entry, world)

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4
    c.setTitle(file_entry.get("title", file_entry["name"]))
    c.setAuthor(company)
    c.setFillColorRGB(0.07, 0.21, 0.36)
    c.rect(0, h - 70, w, 70, stroke=0, fill=1)
    c.setFillColorRGB(1, 1, 1)
    c.setFont("Helvetica-Bold", 15)
    c.drawString(50, h - 42, company)
    c.setFont("Helvetica", 9)
    c.drawString(50, h - 58, "Internal document — Vendor Management Office")
    c.setFillColorRGB(0, 0, 0)
    c.setFont("Helvetica-Bold", 17)
    c.drawString(50, h - 110, file_entry.get("title", file_entry["name"])[:70])
    c.setFont("Helvetica", 9)
    c.drawString(50, h - 126, f"Document: {file_entry['name']}   ·   Revision 3   ·   Classification: CONFIDENTIAL")
    y = h - 160
    c.setFont("Helvetica", 10.5)
    for i, para in enumerate(paragraphs[:6], 1):
        for line in textwrap.wrap(f"{i}. {para}", 95):
            c.drawString(50, y, line)
            y -= 15
        y -= 8
    y -= 10
    c.setFont("Helvetica-Bold", 9.5)
    verify = f"Verify document authenticity: {url}"
    c.setFillColorRGB(0.11, 0.31, 0.57)
    c.drawString(50, y, verify)
    c.linkURL(url, (48, y - 3, 50 + c.stringWidth(verify, "Helvetica-Bold", 9.5), y + 11), relative=0)
    c.setFillColorRGB(0.4, 0.4, 0.4)
    c.setFont("Helvetica-Oblique", 8)
    footer = "CONFIDENTIAL — Bharat Aerotech Systems — do not distribute"
    c.drawString(50, 40, footer)
    c.linkURL(url, (0, 30, w, 55), relative=0)  # link annotation covering the footer
    c.showPage()
    c.save()
    return buf.getvalue()


def make_text_fallback(file_entry: dict, world: dict, session_id: str, base: str | None = None) -> bytes:
    """Used when PDF generation fails: plain-text fake file that still carries the canary."""
    token = canary.create_token(session_id, "pdf", file_entry["name"])
    body = "\n\n".join(template_paragraphs(file_entry, world))
    return (f"{file_entry.get('title', file_entry['name'])}\n{world.get('company')}\n\n{body}\n\n"
            f"Verify document authenticity: {canary_url(token, '.pdf', base)}\n").encode()


def make_env_file(world: dict, session_id: str, label: str = "internal_credentials_backup.txt",
                  base: str | None = None) -> bytes:
    """Fake credentials. All values are random strings that cannot work anywhere."""
    token = canary.create_token(session_id, "env", label)
    lines = [
        f"# {world.get('company')} — internal service credentials backup",
        "# exported by svc-backup (rotation pending)",
        "APP_ENV=production",
        "DB_HOST=db-internal-02.bharataero.example",
        "DB_USER=vendor_portal_svc",
        f"DB_PASSWORD={_rand(20)}",
        f"JWT_SECRET={_rand(40)}",
        f"VENDOR_API_KEY=bas_live_{secrets.token_hex(16)}",
        f"SMTP_PASSWORD={_rand(16)}",
        "ADMIN_USER=portal_admin",
        f"ADMIN_PASSWORD={_rand(14)}",
        f"INTERNAL_API_ENDPOINT={canary_url(token, '', base)}",
    ]
    return ("\n".join(lines) + "\n").encode()


def make_csv(world: dict) -> bytes:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["id", "name", "email", "department", "role", "extension"])
    for e in world.get("employees", []):
        wr.writerow([e.get("id"), e.get("name"), e.get("email"), e.get("dept"), e.get("role"), f"4{int(e.get('id', 0)):03d}"])
    return buf.getvalue().encode()
