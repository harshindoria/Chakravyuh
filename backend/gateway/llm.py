"""LLM provider wrapper: claude | gemini | offline. The LLM has NO tools; it only returns JSON text.

offline → always returns None (callers use their own fallbacks). Never fakes an LLM call.
"""
import asyncio
import json
import logging
import re
import time
from collections import deque

from .config import settings

log = logging.getLogger("chakravyuh.llm")

_gemini_client = None
_claude_client = None
_thinking_supported = True

# ---------------- quota guard (protects free-tier keys) ----------------
_call_times: deque = deque()  # monotonic timestamps of calls in the last 60 s
_cooldown_until = 0.0
calls_made = 0  # total real API calls attempted (for logs/tests)


def reset_budget() -> None:
    global _cooldown_until, calls_made
    _call_times.clear()
    _cooldown_until = 0.0
    calls_made = 0


def budget_available() -> bool:
    now = time.monotonic()
    while _call_times and now - _call_times[0] > 60:
        _call_times.popleft()
    return now >= _cooldown_until and len(_call_times) < max(1, settings.LLM_MAX_CALLS_PER_MIN)


def _note_rate_limit(err: str) -> None:
    """429 / quota → pause all LLM calls (Google sends retryDelay like '13s')."""
    global _cooldown_until
    m = re.search(r"retryDelay'?\"?:\s*'?\"?(\d+(?:\.\d+)?)s", err)
    delay = max(30.0, float(m.group(1)) + 5) if m else 60.0
    _cooldown_until = time.monotonic() + delay
    log.warning("LLM rate-limited: pausing all LLM calls for %.0fs (offline fallback meanwhile)", delay)


def _note_overloaded() -> None:
    global _cooldown_until
    _cooldown_until = max(_cooldown_until, time.monotonic() + 10)


def _parse(text: str) -> dict | None:
    text = (text or "").strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)  # tolerate fenced output
    try:
        data = json.loads(text)
    except ValueError:
        i, j = text.find("{"), text.rfind("}")  # tolerate a sentence around the JSON object
        if i == -1 or j <= i:
            raise
        data = json.loads(text[i:j + 1])
    return data if isinstance(data, dict) else None


# ---------------- Claude (Anthropic SDK) ----------------
def _get_claude():
    global _claude_client
    if _claude_client is None:
        import anthropic

        # no SDK retries: the caller has a hard timeout and an offline fallback
        _claude_client = anthropic.AsyncAnthropic(api_key=settings.ANTHROPIC_API_KEY, max_retries=0)
    return _claude_client


async def _claude_json(system: str, contents: str, timeout: float) -> dict | None:
    client = _get_claude()
    resp = await asyncio.wait_for(
        client.beta.messages.create(
            model=settings.CLAUDE_MODEL,
            max_tokens=8000,
            system=system + "\nRespond with the JSON object only: no prose, no markdown fences.",
            messages=[{"role": "user", "content": contents}],
            output_config={"effort": settings.CLAUDE_EFFORT},
            # honeypot prompts are security-themed: if a safety classifier declines,
            # the API re-runs the request on a fallback model inside the same call
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            timeout=timeout,
        ),
        timeout,
    )
    if resp.stop_reason == "refusal":
        log.warning("Claude declined the request (refusal) — using fallback")
        return None
    if resp.stop_reason == "max_tokens":
        log.warning("Claude output hit max_tokens — using fallback")
        return None
    return _parse("".join(b.text for b in resp.content if b.type == "text"))


# ---------------- Gemini (google-genai SDK) ----------------
def _get_gemini():
    global _gemini_client
    if _gemini_client is None:
        from google import genai  # imported lazily so offline mode never needs network setup

        _gemini_client = genai.Client(api_key=settings.GEMINI_API_KEY)
    return _gemini_client


async def _gemini_json(system: str, contents: str, timeout: float) -> dict | None:
    global _thinking_supported
    from google.genai import types

    def cfg(with_thinking: bool):
        kw = dict(system_instruction=system, response_mime_type="application/json", temperature=0.4)
        if with_thinking:
            kw["thinking_config"] = types.ThinkingConfig(thinking_budget=0)  # minimise thinking for speed
        return types.GenerateContentConfig(**kw)

    client = _get_gemini()
    try:
        resp = await asyncio.wait_for(
            client.aio.models.generate_content(model=settings.GEMINI_MODEL, contents=contents,
                                               config=cfg(_thinking_supported)),
            timeout,
        )
    except asyncio.TimeoutError:
        raise
    except Exception as e:
        if _thinking_supported and "thinking" in str(e).lower():
            _thinking_supported = False  # model rejects thinking_budget=0 → retry without it
            resp = await asyncio.wait_for(
                client.aio.models.generate_content(model=settings.GEMINI_MODEL, contents=contents, config=cfg(False)),
                timeout,
            )
        else:
            raise
    return _parse(resp.text)


async def generate_json(system: str, user: str, schema_hint: str, timeout: float) -> dict | None:
    global calls_made
    provider = settings.effective_llm_provider
    if provider == "offline":
        return None
    if not budget_available():
        log.info("LLM budget used up for this minute (or cooling down) — using offline fallback")
        return None
    _call_times.append(time.monotonic())
    calls_made += 1
    contents = f"{user}\n\nRespond with JSON matching:\n{schema_hint}" if schema_hint else user
    try:
        if provider == "claude":
            return await _claude_json(system, contents, timeout)
        return await _gemini_json(system, contents, timeout)
    except asyncio.TimeoutError:
        log.warning("LLM (%s) timeout after %.1fs", provider, timeout)
    except Exception as e:
        msg = str(e)
        if "429" in msg or "RESOURCE_EXHAUSTED" in msg or type(e).__name__ == "RateLimitError":
            _note_rate_limit(msg)
        elif "503" in msg or "UNAVAILABLE" in msg or "overloaded" in msg.lower():
            _note_overloaded()
        log.warning("LLM (%s) failure: %s: %s", provider, type(e).__name__, msg[:300])
    return None
