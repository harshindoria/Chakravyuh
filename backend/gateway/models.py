"""ALL pydantic models — Section 9.2 of PROJECT_SPEC.md is the source of truth."""
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["low", "medium", "high", "critical"]


class Classification(BaseModel):
    suspicious: bool
    score: int
    reasons: list[str]
    categories: list[str]


class MirageResponse(BaseModel):
    status: int = Field(ge=100, le=599)
    content_type: Literal["text/html", "application/json", "text/plain"]
    body: str = Field(max_length=20000)
    set_cookie: dict[str, str] | None = None  # e.g. {"mirage_sid":"..."}


class TacticItem(BaseModel):
    mitre_id: str  # e.g. "T1190"
    name: str  # e.g. "Exploit Public-Facing Application"


class RecommendedRule(BaseModel):
    kind: Literal["ip_block", "regex"]
    target: Literal["ip", "path", "query", "body", "user_agent"]
    pattern: str = Field(max_length=300)
    description: str


class AnalysisResult(BaseModel):
    summary: str
    intent: str
    tactics: list[TacticItem]
    tools_guess: list[str]
    assets_targeted: list[str]
    iocs: list[str]
    risk_score: int = Field(ge=0, le=100)
    severity: Severity
    next_likely_step: str
    recommended_rules: list[RecommendedRule]
    code_fix_suggestion: str | None = None
