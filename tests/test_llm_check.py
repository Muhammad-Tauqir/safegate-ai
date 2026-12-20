"""LLM key check script (issue #55). No network: providers are faked."""

from __future__ import annotations

import json
import time

import pytest

from app import explainer
from app.config import Settings
from scripts import llm_check

ANSWER = json.dumps({
    "summary": "Hidden instructions were found in this document.",
    "reasons": ["White text tells AI tools what to do."],
    "actions": ["Use the cleaned copy."],
})


def settings(**kw) -> Settings:
    base = dict(GROQ_API_KEY="secret-groq-key", GROQ_MODEL="gm", GEMINI_API_KEY="secret-gemini-key",
                GEMINI_MODEL="km", LLM_TIMEOUT_S=12)
    base.update(kw)
    return Settings(**base)


@pytest.fixture
def fake(monkeypatch):
    """Replace both providers. Set fake.replies[name] to a string, an exception, or a callable."""
    class Fake:
        replies: dict = {}
        calls: list = []

    def make(name):
        def provider(system, user, timeout, s):
            Fake.calls.append((name, timeout))
            r = Fake.replies.get(name, RuntimeError("down"))
            if callable(r) and not isinstance(r, type):
                return r()
            if isinstance(r, Exception):
                raise r
            return r
        return provider

    Fake.replies, Fake.calls = {}, []
    monkeypatch.setattr(explainer, "PROVIDERS", {"groq": make("groq"), "gemini": make("gemini")})
    return Fake


def test_both_providers_pass_within_timeout(fake, capsys):
    fake.replies = {"groq": ANSWER, "gemini": ANSWER}
    assert llm_check.main([], settings=settings()) == 0
    out = capsys.readouterr().out
    assert "PASS" in out and "2/2 providers passed in en" in out
    assert [name for name, _ in fake.calls] == ["groq", "gemini"]
    assert all(timeout == 12 for _, timeout in fake.calls)


def test_failure_exit_1_and_key_is_redacted(fake, capsys):
    fake.replies = {"groq": RuntimeError("401 for key secret-groq-key"), "gemini": ANSWER}
    assert llm_check.main([], settings=settings()) == 1
    out = capsys.readouterr().out
    assert "secret-groq-key" not in out and "***" in out
    assert "1/2 providers passed" in out


def test_provider_timeout_is_a_fail(fake, capsys):
    fake.replies = {"groq": lambda: time.sleep(0.3) or ANSWER, "gemini": ANSWER}
    assert llm_check.main(["--provider", "groq"], settings=settings(LLM_TIMEOUT_S=0.05)) == 1
    assert "no answer within 0.05s" in capsys.readouterr().out


def test_bad_answer_fails_validation(fake, capsys):
    fake.replies = {"groq": "not json", "gemini": ANSWER}
    assert llm_check.main(["--provider", "groq"], settings=settings()) == 1
    assert "failed validation" in capsys.readouterr().out


def test_urdu_requires_urdu_script(fake, capsys):
    fake.replies = {"groq": ANSWER, "gemini": ANSWER}  # English answer to an Urdu prompt
    assert llm_check.main(["--lang", "ur"], settings=settings()) == 1
    assert "2/2" not in capsys.readouterr().out


def test_missing_key_skips_and_unconfigured_exits_2(fake, capsys):
    assert llm_check.main([], settings=settings(GROQ_API_KEY="", GEMINI_MODEL="")) == 2
    captured = capsys.readouterr()
    assert "skipped groq, gemini" in captured.out
    assert "no provider configured" in captured.err


def test_one_provider_missing_still_checks_the_other(fake, capsys):
    fake.replies = {"gemini": ANSWER}
    assert llm_check.main([], settings=settings(GROQ_API_KEY="")) == 0
    out = capsys.readouterr().out
    assert "skipped groq" in out and "1/1 providers passed" in out
    assert [name for name, _ in fake.calls] == ["gemini"]
