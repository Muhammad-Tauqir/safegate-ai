"""Red Agent LLM test planner (issue #30; specs.md 8.14, 9.3)."""

from __future__ import annotations

import json

import pytest

from app import explainer
from app.config import Settings
from app.redteam import generators, red_agent, runner as rt


def _settings(**overrides) -> Settings:
    return Settings(_env_file=None, **overrides)


def test_allowlist_summary_lists_every_technique():
    summary = red_agent.allowlist_summary()
    for tid in generators.TECHNIQUES:
        assert tid in summary


def test_parse_plan_accepts_json_array_and_drops_off_allowlist():
    raw = json.dumps([
        {"technique": "RT_HIDDEN_WHITE", "params": {"variant": 2}},
        {"technique": "RT_MALWARE_DROPPER", "params": {"variant": 0}},
        {"technique": "RT_LEET", "params": {"code": "import os"}},
        {"technique": "RT_PDF_JS", "params": {"variant": -1}},
        {"technique": "RT_ZERO_WIDTH", "params": {"variant": True}},
        {"technique": "RT_METADATA", "params": None},
        {"technique": 123, "params": {}},
        "junk",
        {"technique": "RT_LOOKALIKE_URL", "params": {"variant": 99}},
    ])
    plan = red_agent.parse_plan(raw, n=10)
    assert plan == [
        ("RT_HIDDEN_WHITE", {"variant": 2 % generators.TECHNIQUES["RT_HIDDEN_WHITE"].variants}),
        ("RT_METADATA", {"variant": 0}),
        ("RT_LOOKALIKE_URL", {"variant": 99 % generators.TECHNIQUES["RT_LOOKALIKE_URL"].variants}),
    ]


def test_parse_plan_accepts_object_wrapper_and_code_fence():
    wrapped = '```json\n{"cases": [{"technique": "RT_LEET", "params": {"variant": 1}}]}\n```'
    assert red_agent.parse_plan(wrapped, n=5) == [("RT_LEET", {"variant": 1})]

    alt_key = json.dumps({"suggestions": [{"technique": "RT_PDF_JS", "params": {}}]})
    assert red_agent.parse_plan(alt_key, n=5) == [("RT_PDF_JS", {"variant": 0})]


def test_parse_plan_respects_max_n_and_builds_samples():
    raw = json.dumps([
        {"technique": "RT_HIDDEN_WHITE", "params": {"variant": 0}},
        {"technique": "RT_LEET", "params": {"variant": 1}},
        {"technique": "RT_PDF_JS", "params": {"variant": 0}},
    ])
    plan = red_agent.parse_plan(raw, n=2)
    assert len(plan) == 2
    samples = red_agent.build_samples(plan)
    assert [s.technique for s in samples] == ["RT_HIDDEN_WHITE", "RT_LEET"]
    assert all(isinstance(s, generators.Sample) and s.data for s in samples)


def test_parse_plan_rejects_bad_json_or_shape():
    for bad in ("{not json", "42", '"hello"', '{"a": [1], "b": [2]}', '{"cases": "nope"}'):
        with pytest.raises(ValueError):
            red_agent.parse_plan(bad, n=5)


def test_plan_tests_with_injected_llm_drops_off_allowlist_and_passes_prompt():
    seen = {}

    def fake_llm(system: str, user: str, settings: Settings) -> str:
        seen["system"] = system
        seen["user"] = user
        return json.dumps({
            "cases": [
                {"technique": "RT_SHELLCODE", "params": {"variant": 0}},
                {"technique": "RT_URDU_INJECTION", "params": {"variant": 0}},
            ]
        })

    plan = red_agent.plan_tests(
        n=3,
        settings=_settings(),
        llm=fake_llm,
        previous_misses=["RT_URDU_INJECTION", "RT_EVIL<script>"],
    )
    assert plan == [("RT_URDU_INJECTION", {"variant": 0})]
    assert "RT_HIDDEN_WHITE" in seen["system"]
    assert "RT_URDU_INJECTION" in seen["user"]
    assert "RT_EVIL" not in seen["user"]


def test_plan_tests_returns_empty_on_llm_error_or_bad_output_or_nonpositive_n():
    assert red_agent.plan_tests(n=0, settings=_settings()) == []

    def boom(system, user, settings):
        raise RuntimeError("rate limited")

    assert red_agent.plan_tests(n=5, settings=_settings(), llm=boom) == []
    assert red_agent.plan_tests(n=5, settings=_settings(), llm=lambda *a: "not json") == []
    assert red_agent.plan_tests(n=5, settings=_settings(), llm=lambda *a: "") == []
    assert red_agent.plan_tests(n=5, settings=_settings(GROQ_API_KEY="", GEMINI_API_KEY="")) == []


def test_default_llm_falls_back_to_second_provider(monkeypatch):
    calls = []

    def bad_groq(system, user, timeout, settings):
        calls.append("groq")
        raise RuntimeError("groq down")

    def good_gemini(system, user, timeout, settings):
        calls.append("gemini")
        return json.dumps({"cases": [{"technique": "RT_DOUBLE_EXT", "params": {"variant": 0}}]})

    monkeypatch.setitem(explainer.PROVIDERS, "groq", bad_groq)
    monkeypatch.setitem(explainer.PROVIDERS, "gemini", good_gemini)
    settings = _settings(
        LLM_PRIMARY="groq",
        GROQ_API_KEY="g-key",
        GROQ_MODEL="g-model",
        GEMINI_API_KEY="m-key",
        GEMINI_MODEL="m-model",
    )
    plan = red_agent.plan_tests(n=2, settings=settings)
    assert calls == ["groq", "gemini"]
    assert plan == [("RT_DOUBLE_EXT", {"variant": 0})]


def test_runner_clean_plan_compatibility():
    raw = json.dumps({
        "cases": [
            {"technique": "RT_UNKNOWN", "params": {}},
            {"technique": "RT_EXT_SPOOF", "params": {"variant": 0}},
        ]
    })
    plan = red_agent.plan_tests(n=2, settings=_settings(), llm=lambda *a: raw)
    assert rt.clean_plan(plan, 2) == [("RT_EXT_SPOOF", {"variant": 0})]
