"""Claude provider path, with a fake Anthropic client (no key, no network)."""
import asyncio
from types import SimpleNamespace as NS

import pytest

from backend.gateway import llm
from backend.gateway.config import settings


class FakeMessages:
    def __init__(self, text="", stop_reason="end_turn", delay=0.0, exc=None):
        self.text, self.stop_reason, self.delay, self.exc, self.calls = text, stop_reason, delay, exc, []

    async def create(self, **kw):
        self.calls.append(kw)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.exc:
            raise self.exc
        return NS(stop_reason=self.stop_reason, content=[NS(type="thinking", thinking=""), NS(type="text", text=self.text)])


@pytest.fixture()
def claude(monkeypatch):
    llm.reset_budget()
    monkeypatch.setattr(settings, "LLM_MAX_CALLS_PER_MIN", 1000)
    monkeypatch.setattr(settings, "LLM_PROVIDER", "claude")
    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", "test-not-a-real-key")

    def install(**kw):
        fake = FakeMessages(**kw)
        monkeypatch.setattr(llm, "_claude_client", NS(beta=NS(messages=fake)))
        return fake
    return install


def run(coro):
    return asyncio.run(coro)


def test_provider_selection(monkeypatch):
    monkeypatch.setattr(settings, "LLM_PROVIDER", "claude")
    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", "")
    assert settings.effective_llm_provider == "offline"  # no key → offline
    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", "k")
    assert settings.effective_llm_provider == "claude"


def test_claude_json_ok(claude):
    fake = claude(text='{"status": 200, "content_type": "text/html", "body": "<h1>x</h1>"}')
    assert run(llm.generate_json("sys", "user", "", 2)) == {"status": 200, "content_type": "text/html", "body": "<h1>x</h1>"}
    kw = fake.calls[0]
    assert kw["model"] == settings.CLAUDE_MODEL and kw["fallbacks"] == "default"
    assert "temperature" not in kw and "thinking" not in kw  # rejected on current Claude models


@pytest.mark.parametrize("text", ['```json\n{"ok": true}\n```', 'Here you go: {"ok": true}'])
def test_claude_tolerates_wrapping(claude, text):
    claude(text=text)
    assert run(llm.generate_json("s", "u", "", 2)) == {"ok": True}


@pytest.mark.parametrize("kw", [
    {"text": "not json at all"}, {"text": "[1, 2]"}, {"text": '{"ok": true}', "stop_reason": "refusal"},
    {"text": '{"ok": tr', "stop_reason": "max_tokens"}, {"exc": RuntimeError("boom")}, {"text": "{}", "delay": 1.0},
])
def test_claude_failures_return_none(claude, kw):
    claude(**kw)
    assert run(llm.generate_json("s", "u", "", 0.3)) is None
