"""Red Team Agent — LLM test planner (specs.md 8.14 red_agent.py, 9.3; issue #30, F-RB-1).

Asks the configured LLM (Groq -> Gemini fallback, same pattern as rule_agent.py) to
plan up to `n` harmless test cases from generators.TECHNIQUES only:

    plan = plan_tests(n=10)                    # -> [(technique_id, {"variant": k}), ...]
    samples = build_samples(plan)              # -> [generators.Sample, ...]

The LLM never writes code or file content. Every returned entry is validated with
generators.validate_params(): off-allowlist techniques, unknown params and bad
variants are dropped (logged as warnings). Any LLM failure, timeout or invalid JSON
returns [] so runner.py falls back to its deterministic plan_samples(n).
"""

from __future__ import annotations

import concurrent.futures
import json
import logging
import re
import time
from collections.abc import Callable, Sequence
from typing import Any

from app import explainer
from app.config import Settings, get_settings
from app.redteam import generators

log = logging.getLogger("safegate.red_agent")

SYSTEM_PROMPT = """You are a red-team planner for SafeGate's own test environment. Choose test cases
ONLY from this technique allowlist: {allowlist}. For each, propose harmless
parameter variations (wording, language, placement) using only {{"variant": <non-negative int>}}.
Never write code, never include real malware, exploits, or real brand phishing pages.
Output ONLY a JSON object: {{"cases": [{{"technique": "...", "params": {{"variant": 0}}}}]}}, max {n} items."""

_LIST_KEYS = ("cases", "plan", "tests", "items", "samples")
_llm_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="red-llm")

Plan = list[tuple[str, dict[str, Any]]]
LLMCallable = Callable[[str, str, Settings], str]


def allowlist_summary() -> str:
    """Compact allowlist description for the planner system prompt."""
    parts = [
        f"{tid} (variants: 0-{t.variants - 1}; {t.description})"
        for tid, t in generators.TECHNIQUES.items()
    ]
    return "; ".join(parts)


def build_user_message(n: int, previous_misses: Sequence[str] | None = None) -> str:
    """Build the planner user prompt with the requested sample count and optional misses."""
    payload: dict[str, Any] = {"max_items": n}
    if previous_misses:
        allowed_misses = [m for m in previous_misses if m in generators.TECHNIQUES]
        if allowed_misses:
            payload["previous_misses"] = allowed_misses
    body = json.dumps(payload, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e")
    return f"Plan up to {n} diverse harmless test cases.\n<request>\n{body}\n</request>"


def _strip_fence(raw: str) -> str:
    raw = raw.strip()
    fence = re.match(r"^```(?:json)?\s*(.*?)\s*```$", raw, re.DOTALL)
    return fence.group(1) if fence else raw


def _extract_items(data: Any) -> list[Any]:
    """Accept either a JSON array (specs.md 9.3) or a JSON object wrapping one list."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in _LIST_KEYS:
            if isinstance(data.get(key), list):
                return data[key]
        list_values = [v for v in data.values() if isinstance(v, list)]
        if len(list_values) == 1:
            return list_values[0]
    raise ValueError("LLM plan must be a JSON array or an object containing a list of cases")


def filter_plan(raw_items: Any, n: int) -> Plan:
    """Keep only allowlisted (technique, params); drop everything else."""
    if n <= 0 or not isinstance(raw_items, list):
        return []
    out: Plan = []
    for item in raw_items:
        if isinstance(item, dict):
            technique, params = item.get("technique"), item.get("params")
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            technique, params = item
        else:
            log.warning("red agent dropped malformed item: %r", item)
            continue
        if not isinstance(technique, str):
            log.warning("red agent dropped non-string technique: %r", item)
            continue
        try:
            clean_params = generators.validate_params(technique, params)
        except (ValueError, TypeError) as exc:
            log.warning("red agent dropped %r: %s", item, exc)
            continue
        out.append((technique, clean_params))
        if len(out) == n:
            break
    return out


def parse_plan(raw: str, n: int) -> Plan:
    """Parse raw LLM JSON and return only validated, allowlisted (technique, params)."""
    if n <= 0:
        return []
    try:
        data = json.loads(_strip_fence(raw))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    return filter_plan(_extract_items(data), n)


def _ask_default_llm(system: str, user: str, settings: Settings) -> str | None:
    """Try configured providers in order within the shared LLM budget."""
    deadline = time.monotonic() + max(settings.LLM_BUDGET_S, 1.0)
    for name in explainer.provider_order("en", settings):
        remaining = min(deadline - time.monotonic(), settings.LLM_TIMEOUT_S)
        if remaining < 0.5:
            break
        try:
            future = _llm_pool.submit(explainer.PROVIDERS[name], system, user, remaining, settings)
            raw = future.result(timeout=remaining)
        except Exception as exc:  # noqa: BLE001 - try the next provider on any error
            log.warning("red agent LLM %s failed: %s: %s", name, type(exc).__name__, str(exc)[:200])
            continue
        if isinstance(raw, str) and raw.strip():
            return raw
    return None


def plan_tests(
    n: int = 10,
    settings: Settings | None = None,
    *,
    llm: LLMCallable | None = None,
    previous_misses: Sequence[str] | None = None,
) -> Plan:
    """Ask the LLM for up to `n` harmless test cases, keeping allowlisted entries only.

    Returns [] if no LLM is configured, the provider fails, or the answer is invalid,
    allowing runner.py to fall back to plan_samples(n).
    """
    if n <= 0:
        return []
    settings = settings or get_settings()
    system = SYSTEM_PROMPT.format(allowlist=allowlist_summary(), n=n)
    user = build_user_message(n, previous_misses)

    if llm is not None:
        try:
            raw = llm(system, user, settings)
        except Exception as exc:  # noqa: BLE001 - planner failure falls back to default plan
            log.warning("red agent LLM failed: %s: %s", type(exc).__name__, str(exc)[:200])
            return []
    else:
        raw = _ask_default_llm(system, user, settings)

    if not isinstance(raw, str) or not raw.strip():
        return []
    try:
        return parse_plan(raw, n)
    except ValueError as exc:
        log.warning("red agent plan rejected while parsing: %s", exc)
        return []


def build_samples(plan: Plan) -> list[generators.Sample]:
    """Build deterministic harmless samples from a validated plan."""
    return [generators.build(technique, params) for technique, params in plan]
