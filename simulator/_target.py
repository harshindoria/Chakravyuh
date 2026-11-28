"""Shared target guard for the simulators (Rule 10, extended for your OWN public deployment).

Allowed targets: localhost / 127.0.0.1, the host in PUBLIC_BASE_URL (.env), or the tunnel URL that
./start_public.sh saved in .public_url. Anything else is refused: never attack sites you don't own.
`--target public` picks your saved public URL.
"""
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.gateway.config import settings  # noqa: E402

PUBLIC_URL_FILE = ROOT / ".public_url"


def public_url() -> str:
    if PUBLIC_URL_FILE.exists():
        return PUBLIC_URL_FILE.read_text().strip()
    return settings.PUBLIC_BASE_URL.strip()


def resolve(target: str) -> str:
    """Return the base URL to attack, or exit if it is not one of YOUR deployments."""
    if target == "public":
        target = public_url()
        if not target:
            sys.exit("No public URL known: run ./start_public.sh or set PUBLIC_BASE_URL in .env")
    allowed = {"localhost", "127.0.0.1"}
    for u in (settings.PUBLIC_BASE_URL, public_url()):
        if u and urlparse(u).hostname:
            allowed.add(urlparse(u).hostname)
    host = urlparse(target).hostname
    if host not in allowed:
        print(f"\033[91mRefusing to target {target!r}: only localhost or YOUR deployment "
              f"(PUBLIC_BASE_URL / .public_url) is allowed (Rule 10).\033[0m")
        sys.exit(2)
    return target.rstrip("/")


def auth_headers() -> dict:
    """The SOC token lets the gateway trust X-Demo-Client-IP (fake attacker IPs) in a public deployment."""
    return {"X-SOC-Token": settings.SOC_TOKEN} if settings.SOC_TOKEN else {}
