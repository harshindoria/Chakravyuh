"""Central configuration. The ONLY module that reads environment variables / .env."""
import ipaddress
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=str(ROOT_DIR / ".env"), extra="ignore")

    LLM_PROVIDER: str = "offline"
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.5-flash"
    # tried in order when a model is rate-limited / out of daily quota (free tier: limits are per model)
    GEMINI_FALLBACK_MODELS: str = ""
    ANTHROPIC_API_KEY: str = ""
    CLAUDE_MODEL: str = "claude-opus-5-5"
    CLAUDE_EFFORT: str = "low"  # low keeps mirage responses fast
    LLM_TIMEOUT_SECONDS: float = 4.0
    # which features may call the LLM (keeps free-tier quotas safe)
    MIRAGE_USE_LLM: bool = False  # fake world / pages / PDF text: many calls per attack
    DETECTIVE_USE_LLM: bool = True  # attacker analysis: a few calls per attack, runs in background
    LLM_MAX_CALLS_PER_MIN: int = 4  # global cap across all features (Gemini free tier allows 5/min/model)
    DETECTIVE_TIMEOUT_SECONDS: float = 35.0  # background only; leaves room to try a few Gemini models
    DETECTIVE_LLM_MIN_INTERVAL: float = 15.0  # per session: at most one AI analysis every N seconds
    TRUSTED_IPS: str = ""  # comma-separated IPs/CIDRs that are never diverted, e.g. 10.0.0.0/8,198.51.100.7
    DEMO_MODE: bool = True  # trust X-Demo-Client-IP from anyone (localhost demos only!)
    # ---- public deployment ----
    SOC_TOKEN: str = ""  # if set, /_soc/* (dashboard API, WebSocket, reports) requires it
    ALLOW_DEMO_TOOLS: bool = False  # enable /_soc/demo/* (reset, canary-open) even when DEMO_MODE=false
    CLIENT_IP_HEADER: str = ""  # "" = socket peer | "cf-connecting-ip" | "x-forwarded-for"
    XFF_TRUSTED_HOPS: int = 1  # with x-forwarded-for: proxies we trust; 1 = take the rightmost entry
    PUBLIC_BASE_URL: str = ""  # e.g. https://chakravyuh.onrender.com — simulators may target this host
    REAL_APP_URL: str = "http://localhost:8001"
    CANARY_BASE_URL: str = "http://localhost:8000/c"
    DB_PATH: str = "./chakra.db"
    COMPANY_NAME: str = "Bharat Aerotech Systems Pvt Ltd"
    DASHBOARD_ORIGIN: str = "http://localhost:5173"
    MAX_BODY_BYTES: int = 65536

    @field_validator("*", mode="before")
    @classmethod
    def _strip_inline_comment(cls, v):
        # tolerate "value   # comment" style lines from .env.example
        if isinstance(v, str) and " #" in v:
            v = v.split(" #", 1)[0]
        return v.strip() if isinstance(v, str) else v

    @property
    def effective_llm_provider(self) -> str:
        """'claude' / 'gemini' only when selected AND its key is configured; otherwise 'offline'."""
        provider = self.LLM_PROVIDER.lower()
        if provider == "claude" and self.ANTHROPIC_API_KEY:
            return "claude"
        if provider == "gemini" and self.GEMINI_API_KEY:
            return "gemini"
        return "offline"

    def llm_enabled_for(self, feature: str) -> bool:
        """feature: 'mirage' | 'detective'."""
        if self.effective_llm_provider == "offline":
            return False
        return self.MIRAGE_USE_LLM if feature == "mirage" else self.DETECTIVE_USE_LLM

    @property
    def llm_features(self) -> list[str]:
        return [f for f in ("mirage", "detective") if self.llm_enabled_for(f)]

    @property
    def trusted_networks(self) -> list:
        nets = []
        for part in self.TRUSTED_IPS.split(","):
            part = part.strip()
            if part:
                try:
                    nets.append(ipaddress.ip_network(part, strict=False))
                except ValueError:
                    pass  # ignore malformed entries
        return nets

    @property
    def gemini_models(self) -> list[str]:
        extra = [m.strip() for m in self.GEMINI_FALLBACK_MODELS.split(",") if m.strip()]
        return list(dict.fromkeys([self.GEMINI_MODEL, *extra]))

    @property
    def demo_tools_enabled(self) -> bool:
        return self.DEMO_MODE or self.ALLOW_DEMO_TOOLS

    @property
    def db_path(self) -> Path:
        p = Path(self.DB_PATH)
        return p if p.is_absolute() else (ROOT_DIR / p).resolve()

    @property
    def reports_dir(self) -> Path:
        return ROOT_DIR / "reports"


settings = Settings()
