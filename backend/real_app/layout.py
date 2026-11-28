"""Shared layout renderer: used by the real app AND by the gateway's Mirage so they look identical."""
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from backend.gateway.config import settings

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"

env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=select_autoescape(["html"]))
env.globals["company"] = settings.COMPANY_NAME


def render(template: str, **ctx) -> str:
    return env.get_template(template).render(**ctx)


def render_layout(title: str, body_html: str, user: str | None) -> str:
    """Wrap an (already sanitised) HTML fragment in the portal layout."""
    return env.get_template("base.html").render(title=title, body_html=body_html, user=user)
