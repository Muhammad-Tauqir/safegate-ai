"""Rule Agent and validator (specs.md 8.15, 9.4; issue #32).

A missed Red Team sample is passed as its technique ID, extracted text and
evidence JSON (never as an untrusted upload).  The LLM proposes ONE rule:

    {"kind": "yara" | "regex", "name": "...", "body": "...", "rationale": "..."}

The validator is the gate, not the LLM:

1. Compile with yara.compile(includes=False) or re.compile.
2. Match the missed sample's extracted text.
3. Match nothing in testdata/clean/ (raw bytes and extracted text for YARA;
   normalized extracted text for regex, exactly as injection.py sees it).
4. Reject overly broad rules (regex < 6 chars / catch-all / nested quantifiers;
   YARA with no literal string of at least 6 chars or with import/include).
5. YARA meta must have severity, description and author; learned YARA severity
   is raised to at least "high" so one match changes the verdict.

Accepted rules are written by app/redteam/rule_store.py; pending rules wait for
admin approval when AUTO_ACCEPT_RULES=false.
"""

from __future__ import annotations

import ast
import concurrent.futures
import json
import logging
import re
import time
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from sqlmodel import Session

from app import explainer
from app.config import Settings, get_settings
from app.redteam import rule_store
from app.redteam.clean_fixtures import CleanFile, DEFAULT_CLEAN_DIR, load_clean_files

log = logging.getLogger("safegate.rule_agent")

SYSTEM_PROMPT = """You write detection rules for SafeGate. Given a missed test case (technique and
evidence), propose ONE rule that detects it with minimal false positives.
Output ONLY JSON: {"kind":"yara"|"regex","name":"...","body":"...",
"rationale":"..."}. YARA rules must include meta severity/description/author.
Prefer specific strings (≥6 chars). Never use catch-all patterns."""

MAX_SAMPLE_TEXT = 8000
MAX_BODY = 10000
MAX_NAME = 64
MAX_RATIONALE = 500
RULE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
YARA_RULE_RE = re.compile(
    r"(?m)^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
YARA_STRING_RE = re.compile(r'\$[A-Za-z0-9_]*\s*=\s*"((?:\\.|[^"\\])*)"')
YARA_IMPORT_RE = re.compile(r"(?m)^\s*import\b")
YARA_INCLUDE_RE = re.compile(r"(?m)^\s*include\b")
YARA_SEVERITY_RE = re.compile(r'(?m)^(\s*severity\s*=\s*")[^"]*(")')
VALID_YARA_SEVERITIES = {"critical", "high", "medium", "low", "info"}
HIGH_SEVERITIES = {"critical", "high"}

# Same normalization as sandbox/analyzers/injection.py so regex validation
# predicts what the injection analyzer will actually see.
_LEET = str.maketrans({"1": "i", "0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})

_llm_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="rule-llm")


@dataclass(frozen=True)
class RuleProposal:
    kind: str  # yara | regex
    name: str
    body: str
    rationale: str = ""


@dataclass(frozen=True)
class ValidationResult:
    ok: bool
    reason: str
    rule: RuleProposal | None = None
    severity: str | None = None


@dataclass(frozen=True)
class RuleOutcome:
    status: str  # active | pending | rejected | no_proposal
    proposal: RuleProposal | None = None
    reason: str = ""
    rule_id: int | None = None
    severity: str | None = None


# --- parsing the LLM proposal -------------------------------------------------


def _strip_fence(raw: str) -> str:
    raw = raw.strip()
    fence = re.match(r"^```(?:json)?\s*(.*?)\s*```$", raw, re.DOTALL)
    return fence.group(1) if fence else raw


def parse_proposal(raw: str) -> RuleProposal:
    """Parse the LLM's JSON answer. Raises ValueError on anything malformed."""
    try:
        data = json.loads(_strip_fence(raw))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("proposal must be a JSON object")
    kind = data.get("kind")
    name = data.get("name")
    body = data.get("body")
    rationale = data.get("rationale", "")
    if kind not in {"yara", "regex"}:
        raise ValueError("kind must be 'yara' or 'regex'")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("name must be a non-empty string")
    if not isinstance(body, str) or not body.strip():
        raise ValueError("body must be a non-empty string")
    if not isinstance(rationale, str):
        raise ValueError("rationale must be a string")
    name, body = name.strip(), body.strip()
    if len(name) > MAX_NAME or len(body) > MAX_BODY or len(rationale) > MAX_RATIONALE:
        raise ValueError("proposal field is too long")
    return RuleProposal(kind=kind, name=name, body=body, rationale=rationale.strip())


# --- text normalization -------------------------------------------------------


def injection_variants(text: str) -> list[str]:
    """The normalized + leet variants injection.find_injections checks."""
    norm = unicodedata.normalize("NFKC", text)
    norm = "".join(ch for ch in norm if unicodedata.category(ch) != "Cf")
    norm = re.sub(r"\s+", " ", norm).strip().lower()
    variants = [norm]
    leet = norm.translate(_LEET)
    if leet != norm:
        variants.append(leet)
    return variants


# --- regex safety -------------------------------------------------------------


def _quantifier_end(pattern: str, i: int) -> int | None:
    """End index after a quantifier starting at i, or None if none starts there."""
    n = len(pattern)
    if i >= n:
        return None
    ch = pattern[i]
    if ch in "*+?":
        end = i + 1
        if end < n and pattern[end] in "?+":
            end += 1
        return end
    if ch == "{":
        m = re.match(r"\{(?:\d+(?:,\d*)?|,\d+)\}", pattern[i:])
        if not m:
            return None
        end = i + m.end()
        if end < n and pattern[end] in "?+":
            end += 1
        return end
    return None


def has_nested_quantifiers(pattern: str) -> bool:
    """True for patterns like (a+)+ or (?:ab*)* that can backtrack catastrophically.

    A small scanner tracks whether each group currently contains a quantifier;
    when a group closes and is itself quantified, that is a nested repetition.
    Character classes, escapes and group-extension prefixes (?:, ?=, ?P<...>)
    are skipped so they are not mistaken for quantifiers.
    """
    stack = [False]
    i = 0
    n = len(pattern)
    in_class = False
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "(":
            stack.append(False)
            i += 1
            if i < n and pattern[i] == "?":
                i += 1
                if i < n and pattern[i] == "#":  # comment group (?#...)
                    close = pattern.find(")", i + 1)
                    stack.pop()
                    i = n if close == -1 else close + 1
                    continue
                if i < n and pattern[i] == "P":
                    i += 1
                    if i < n and pattern[i] == "<":
                        close = pattern.find(">", i + 1)
                        i = n if close == -1 else close + 1
                    elif i < n and pattern[i] == "=":
                        close = pattern.find(")", i + 1)
                        i = n if close == -1 else close + 1
                elif i < n and pattern[i] == "<":
                    i += 1
                    if i < n and pattern[i] in "=!":
                        i += 1
                    else:
                        close = pattern.find(">", i)
                        i = n if close == -1 else close + 1
                elif i < n and pattern[i] in ":=>!":
                    i += 1
            continue
        if ch == ")":
            inner_quantified = stack.pop() if len(stack) > 1 else False
            if inner_quantified and stack:
                stack[-1] = True
            end = _quantifier_end(pattern, i + 1)
            if end is not None:
                if inner_quantified:
                    return True
                stack[-1] = True
                i = end
                continue
            i += 1
            continue
        end = _quantifier_end(pattern, i)
        if end is not None:
            stack[-1] = True
            i = end
            continue
        i += 1
    return False


def _is_catch_all(pattern: str) -> bool:
    """Reject patterns such as `.*`, `(?s).*` or `^.+$` with no specific content."""
    p = pattern.strip()
    while True:
        inline = re.match(r"^\(\?[aiLmsux-]+\)", p)
        if inline:
            p = p[inline.end():].strip()
            continue
        if p.startswith("(") and p.endswith(")") and _wrapped_in_one_group(p):
            p = p[1:-1].strip()
            continue
        break
    p = p.strip("^$").strip()
    return p in {".*", ".+", ".*?", ".+?", "[\\s\\S]*", "[\\s\\S]+",
                 "(?s).*", "(?s).+", "(?i).*"}


def _wrapped_in_one_group(pattern: str) -> bool:
    """True when the first '(' closes at the very end of the pattern."""
    depth = 0
    in_class = False
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i == len(pattern) - 1
        i += 1
    return False


# --- validators ---------------------------------------------------------------


def _reject(reason: str) -> ValidationResult:
    return ValidationResult(ok=False, reason=reason)


def _accept(rule: RuleProposal, severity: str) -> ValidationResult:
    return ValidationResult(ok=True, reason="validated: matches the miss and 0 clean matches",
                            rule=rule, severity=severity)


def validate_yara(proposal: RuleProposal, sample_text: str,
                  clean_files: Sequence[CleanFile]) -> ValidationResult:
    """Validate a proposed YARA rule against the miss and every clean fixture."""
    if not sample_text.strip():
        return _reject("missed sample has no extracted text")
    source = proposal.body.strip()
    if YARA_IMPORT_RE.search(source):
        return _reject("YARA imports are not allowed")
    if YARA_INCLUDE_RE.search(source):
        return _reject("YARA includes are not allowed")
    names = YARA_RULE_RE.findall(source)
    if len(names) != 1:
        return _reject("YARA body must contain exactly one rule")
    rule_name = names[0]
    if not RULE_NAME_RE.fullmatch(rule_name):
        return _reject("YARA rule name must be a safe identifier")

    literals = _yara_string_literals(source)
    if not any(len(value) >= 6 for value in literals):
        return _reject("YARA rule needs at least one literal string of 6+ characters")

    try:
        import yara
    except ImportError:
        return _reject("YARA compiler is not installed in the app")
    try:
        compiled = yara.compile(source=source, includes=False)
    except Exception as exc:  # noqa: BLE001 - any compiler error rejects the rule
        return _reject(f"YARA compile failed: {exc}")

    sample = sample_text.encode("utf-8", "replace")
    match = _yara_match(compiled, rule_name, sample)
    if match is None:
        return _reject("YARA rule does not match the missed sample")
    meta = match.meta or {}
    meta_problem = _check_yara_meta(meta)
    if meta_problem:
        return _reject(meta_problem)
    severity = str(meta.get("severity")).strip().lower()
    if severity not in VALID_YARA_SEVERITIES:
        return _reject("YARA meta severity must be critical/high/medium/low/info")
    if severity not in HIGH_SEVERITIES:
        # Learned rules must be at least high so one match changes the verdict.
        upgraded = YARA_SEVERITY_RE.sub(r'\1high\2', source, count=1)
        if upgraded == source:
            return _reject("could not raise YARA severity to high")
        source = upgraded
        try:
            compiled = yara.compile(source=source, includes=False)
        except Exception as exc:  # noqa: BLE001
            return _reject(f"YARA compile failed after severity update: {exc}")
        match = _yara_match(compiled, rule_name, sample)
        if match is None:
            return _reject("YARA rule stopped matching after severity update")
        severity = "high"

    try:
        for clean in clean_files:
            if _yara_hits_clean(compiled, clean):
                return _reject(f"YARA rule matches clean file: {clean.name}")
    except Exception as exc:  # noqa: BLE001 - scanner error means not proven FP-free
        return _reject(f"YARA clean-set scan failed: {exc}")

    return _accept(RuleProposal(kind="yara", name=rule_name, body=source,
                                rationale=proposal.rationale), severity)


def _yara_string_literals(source: str) -> list[str]:
    out: list[str] = []
    for raw in YARA_STRING_RE.findall(source):
        try:
            value = ast.literal_eval('"' + raw + '"')
        except (SyntaxError, ValueError):
            value = raw
        out.append(str(value))
    return out


def _yara_match(compiled, rule_name: str, data: bytes):
    matches = compiled.match(data=data)
    return next((m for m in matches if getattr(m, "rule", None) == rule_name), None)


def _check_yara_meta(meta: dict) -> str | None:
    for field in ("severity", "description", "author"):
        value = meta.get(field)
        if not isinstance(value, str) or not value.strip():
            return f"YARA meta is missing {field}"
    return None


def _yara_hits_clean(compiled, clean: CleanFile) -> bool:
    if compiled.match(data=clean.raw):
        return True
    for text in clean.texts:
        if text and compiled.match(data=text.encode("utf-8", "replace")):
            return True
    return False


def validate_regex(proposal: RuleProposal, sample_text: str,
                   clean_files: Sequence[CleanFile]) -> ValidationResult:
    """Validate a proposed injection regex against the miss and clean fixtures."""
    if not sample_text.strip():
        return _reject("missed sample has no extracted text")
    if not RULE_NAME_RE.fullmatch(proposal.name):
        return _reject("regex rule name must be a safe identifier")
    pattern_text = proposal.body.strip()
    if _is_catch_all(pattern_text):
        return _reject("regex is a catch-all pattern")
    if len(pattern_text) < 6:
        return _reject("regex must be at least 6 characters")
    if has_nested_quantifiers(pattern_text):
        return _reject("regex has nested quantifiers")
    try:
        regex = re.compile(pattern_text, re.IGNORECASE)
    except re.error as exc:
        return _reject(f"regex compile failed: {exc}")

    if not any(regex.search(v) for v in injection_variants(sample_text)):
        return _reject("regex does not match the missed sample")
    for clean in clean_files:
        for text in clean.texts:
            if any(regex.search(v) for v in injection_variants(text)):
                return _reject(f"regex matches clean file: {clean.name}")

    return _accept(RuleProposal(kind="regex", name=proposal.name, body=pattern_text,
                                rationale=proposal.rationale), "high")


def validate_proposal(proposal: RuleProposal, sample_text: str,
                      clean_files: Sequence[CleanFile] | None = None,
                      clean_dir: str | None = None) -> ValidationResult:
    """Validate one proposal; loads the committed clean set when not supplied."""
    if clean_files is None:
        try:
            clean_files = load_clean_files(clean_dir or DEFAULT_CLEAN_DIR)
        except (OSError, ValueError) as exc:
            return _reject(f"clean set could not be read: {exc}")
    if proposal.kind == "yara":
        return validate_yara(proposal, sample_text, clean_files)
    if proposal.kind == "regex":
        return validate_regex(proposal, sample_text, clean_files)
    return _reject(f"unsupported rule kind: {proposal.kind!r}")


# --- LLM call -----------------------------------------------------------------


def build_user_message(technique: str, sample_text: str, evidence: Any = None) -> str:
    """Wrap the missed sample's technique, extracted text and evidence as data."""
    payload = {
        "technique": technique,
        "extracted_text": sample_text[:MAX_SAMPLE_TEXT],
        "evidence": {} if evidence is None else evidence,
    }
    body = json.dumps(payload, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e")
    return f"<missed_sample>\n{body}\n</missed_sample>"


def _ask_default_llm(technique: str, sample_text: str, evidence: Any,
                     settings: Settings) -> str | None:
    """Try configured providers in order; return the first raw answer, else None."""
    user = build_user_message(technique, sample_text, evidence)
    deadline = time.monotonic() + max(settings.LLM_BUDGET_S, 1.0)
    for name in explainer.provider_order("en", settings):
        remaining = min(deadline - time.monotonic(), settings.LLM_TIMEOUT_S)
        if remaining < 0.5:
            break
        try:
            future = _llm_pool.submit(explainer.PROVIDERS[name], SYSTEM_PROMPT, user, remaining, settings)
            raw = future.result(timeout=remaining)
        except Exception as exc:  # noqa: BLE001 - any provider error means try the next one
            log.warning("rule LLM %s failed: %s: %s", name, type(exc).__name__, str(exc)[:200])
            continue
        if isinstance(raw, str) and raw.strip():
            return raw
    return None


def propose_rule(technique: str, sample_text: str, evidence: Any = None,
                 settings: Settings | None = None,
                 llm: Callable[[str, str, Settings], str] | None = None) -> RuleProposal | None:
    """Ask the LLM for one proposal and parse it. Returns None if no valid JSON."""
    if not isinstance(technique, str) or not technique.strip():
        raise ValueError("technique must be a non-empty string")
    settings = settings or get_settings()
    if llm is not None:
        user = build_user_message(technique, sample_text, evidence)
        try:
            raw = llm(SYSTEM_PROMPT, user, settings)
        except Exception as exc:  # noqa: BLE001 - agent failure is a rejected/no proposal
            log.warning("rule LLM failed: %s: %s", type(exc).__name__, str(exc)[:200])
            return None
        raw = raw if isinstance(raw, str) else ""
    else:
        raw = _ask_default_llm(technique, sample_text, evidence, settings) or ""
    try:
        return parse_proposal(raw)
    except ValueError as exc:
        log.warning("rule proposal rejected while parsing: %s", exc)
        return None


# --- end-to-end Rule Agent ----------------------------------------------------


def process_missed_sample(session: Session, settings: Settings, technique: str,
                          sample_text: str, evidence: Any = None,
                          clean_files: Sequence[CleanFile] | None = None,
                          llm: Callable[[str, str, Settings], str] | None = None) -> RuleOutcome:
    """Propose, validate and store a rule for one missed benign sample.

    With AUTO_ACCEPT_RULES=true an accepted rule is activated immediately. With
    false it is stored as pending in the DB (status pending) and not written to
    disk until an admin approves it (rule_store.pending_to_active).
    """
    proposal = propose_rule(technique, sample_text, evidence, settings, llm)
    if proposal is None:
        return RuleOutcome("no_proposal", reason="LLM did not return a valid rule proposal")

    clean_dir = str(getattr(settings, "CLEAN_TESTDATA_DIR", DEFAULT_CLEAN_DIR))
    validation = validate_proposal(proposal, sample_text, clean_files=clean_files, clean_dir=clean_dir)
    if not validation.ok or validation.rule is None:
        return RuleOutcome("rejected", proposal=proposal, reason=validation.reason)
    rule = validation.rule

    status = "active" if settings.AUTO_ACCEPT_RULES else "pending"
    if status == "active":
        rule_store.activate_rule(settings, rule.name, rule.kind, rule.body)
    row = rule_store.record_rule(session, rule.name, rule.kind, rule.body, status,
                                 fp_count=0, technique=technique)
    return RuleOutcome(status=status, proposal=rule, reason=validation.reason,
                       rule_id=row.id, severity=validation.severity)


def approve_pending_rule(session: Session, settings: Settings, rule_id: int):
    """One-click approval for a pending rule (admin endpoint/UI uses this)."""
    return rule_store.pending_to_active(session, settings, rule_id)
