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
    _model_cooldown.clear()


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


class AllModelsCoolingDown(Exception):
    pass


_model_cooldown: dict[str, float] = {}  # gemini model -> monotonic time it may be used again
PER_MODEL_TIMEOUT = 12.0  # seconds per model when more models are left to try


def _retry_delay(err: str) -> float:
    m = re.search(r"retryDelay'?\"?:\s*'?\"?(\d+(?:\.\d+)?)s", err)
    return max(30.0, float(m.group(1)) + 5) if m else 60.0


async def _gemini_json(system: str, contents: str, timeout: float) -> dict | None:
    """Try GEMINI_MODEL, then GEMINI_FALLBACK_MODELS; a model that is out of quota/overloaded is skipped
    until its own retry time (free-tier quotas are per model), without pausing the others."""
    global _thinking_supported
    from google.genai import types

    def cfg(with_thinking: bool):
        kw = dict(system_instruction=system, response_mime_type="application/json", temperature=0.4)
        if with_thinking:
            kw["thinking_config"] = types.ThinkingConfig(thinking_budget=0)  # minimise thinking for speed
        return types.GenerateContentConfig(**kw)

    client = _get_gemini()
    deadline = time.monotonic() + timeout
    models = [m for m in settings.gemini_models if time.monotonic() >= _model_cooldown.get(m, 0)]
    for i, model in enumerate(models):
        left = deadline - time.monotonic()
        if left <= 1:
            raise asyncio.TimeoutError()
        # one slow model must not eat the whole budget when others are waiting
        if i < len(models) - 1:
            left = min(left, PER_MODEL_TIMEOUT)
        try:
            try:
                resp = await asyncio.wait_for(
                    client.aio.models.generate_content(model=model, contents=contents, config=cfg(_thinking_supported)),
                    left,
                )
            except asyncio.TimeoutError:
                raise
            except Exception as e:
                if _thinking_supported and "thinking" in str(e).lower():
                    _thinking_supported = False  # model rejects thinking_budget=0 → retry without it
                    resp = await asyncio.wait_for(
                        client.aio.models.generate_content(model=model, contents=contents, config=cfg(False)),
                        max(1.0, deadline - time.monotonic()),
                    )
                else:
                    raise
        except asyncio.TimeoutError:
            if i < len(models) - 1 and deadline - time.monotonic() > 1:
                _model_cooldown[model] = time.monotonic() + 120
                log.warning("Gemini %s too slow (>%.0fs): skipping it for 2 min, trying the next model", model, left)
                continue
            raise
        except Exception as e:
            msg = str(e)
            if "429" in msg or "RESOURCE_EXHAUSTED" in msg:
                _model_cooldown[model] = time.monotonic() + _retry_delay(msg)
                log.warning("Gemini %s out of quota: skipping it for %.0fs, trying the next model", model,
                            _model_cooldown[model] - time.monotonic())
                continue
            if "503" in msg or "UNAVAILABLE" in msg or "404" in msg:
                _model_cooldown[model] = time.monotonic() + (60 if "503" in msg else 3600)
                log.warning("Gemini %s unavailable (%s): trying the next model", model, msg[:40])
                continue
            raise
        return _parse(resp.text)
    raise AllModelsCoolingDown("all Gemini models are out of quota or unavailable right now")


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
        if provider != "gemini" and ("429" in msg or "RESOURCE_EXHAUSTED" in msg or type(e).__name__ == "RateLimitError"):
            _note_rate_limit(msg)
        elif "503" in msg or "UNAVAILABLE" in msg or "overloaded" in msg.lower():
            _note_overloaded()
        log.warning("LLM (%s) failure: %s: %s", provider, type(e).__name__, msg[:300])
    return None
