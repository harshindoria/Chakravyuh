"""SOC access control for public deployments.

If SOC_TOKEN is set, every /_soc/* request (REST, WebSocket, report PDFs) must carry it in the
`X-SOC-Token` header or a `token` query parameter. /_soc/health and the dashboard's static files
(/_soc/ui/*) stay public: they reveal nothing.
"""
import hmac
from urllib.parse import parse_qs

from .config import settings

PUBLIC_SOC_PATHS = ("/_soc/health", "/_soc/ui")


def token_ok(value: str | None) -> bool:
    return bool(settings.SOC_TOKEN) and bool(value) and hmac.compare_digest(value, settings.SOC_TOKEN)


def _scope_token(scope) -> str:
    for k, v in scope.get("headers", []):
        if k == b"x-soc-token":
            return v.decode("latin-1")
    qs = parse_qs(scope.get("query_string", b"").decode("latin-1"))
    return (qs.get("token") or [""])[0]


class SocAuth:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if (settings.SOC_TOKEN and scope["type"] in ("http", "websocket") and path.startswith("/_soc/")
                and not path.startswith(PUBLIC_SOC_PATHS)
                and not (scope["type"] == "http" and scope.get("method") == "OPTIONS")
                and not token_ok(_scope_token(scope))):
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 4401})
                return
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b'{"ok":false,"error":"SOC token required"}'})
            return
        await self.app(scope, receive, send)
