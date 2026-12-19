"""Scoring engine (specs.md 8.11, issue #7). Rules decide the verdict; the LLM never does.

Pure and deterministic: the same findings always give the same score and verdict.

    result = score_findings(evidence.findings)
    result.score, result.verdict, result.findings  # findings deduped, most severe first
"""

from __future__ import annotations

from dataclasses import dataclass

from app.config import Settings, get_settings
from app.models import Finding, Verdict

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# A YARA rule that re-detects what an analyzer already reports counts once.
# YARA finding ID -> analyzer IDs it folds into (first one present wins).
YARA_OVERLAPS: dict[str, tuple[str, ...]] = {
    "YARA_MATCH:AI_Prompt_Injection_Phrases": ("PROMPT_INJECTION", "PROMPT_INJECTION_HIDDEN"),
    "YARA_MATCH:Office_AutoOpen_Macro": ("VBA_AUTOEXEC",),
    "YARA_MATCH:PDF_JavaScript_Marker": ("PDF_JAVASCRIPT",),
}

# Combo floors: when every ID in the set is present, the score is at least the floor.
COMBOS: list[tuple[frozenset[str], int]] = [
    (frozenset({"PROMPT_INJECTION_HIDDEN"}), 80),
    (frozenset({"TYPE_MISMATCH", "EXECUTABLE_CONTENT"}), 90),
    (frozenset({"VBA_AUTOEXEC", "VBA_SUSPICIOUS_KEYWORD"}), 85),
]


@dataclass(frozen=True)
class ScoreResult:
    score: int
    verdict: Verdict
    findings: list[Finding]  # deduped, sorted most severe first


def _rank(f: Finding) -> int:
    return SEVERITY_RANK[f.severity]


def _merge(keep: Finding, other: Finding) -> Finding:
    """Fold `other` into `keep`: add counts, take the higher severity."""
    severity = keep.severity if _rank(keep) >= _rank(other) else other.severity
    return keep.model_copy(update={"count": keep.count + other.count, "severity": severity})


def dedupe_by_id(findings: list[Finding]) -> dict[str, Finding]:
    """One finding per ID. The most severe occurrence supplies detail/location/snippet."""
    out: dict[str, Finding] = {}
    for f in findings:
        if f.id not in out:
            out[f.id] = f
        elif _rank(f) > _rank(out[f.id]):
            out[f.id] = _merge(f, out[f.id])
        else:
            out[f.id] = _merge(out[f.id], f)
    return out


def fold_overlaps(by_id: dict[str, Finding]) -> dict[str, Finding]:
    """Count one detection once when two checks report it."""
    by_id = dict(by_id)
    for yara_id, targets in YARA_OVERLAPS.items():
        target = next((t for t in targets if t in by_id), None)
        if yara_id in by_id and target:
            by_id[target] = _merge(by_id[target], by_id.pop(yara_id))

    # Hidden text is also part of the full text, so the injection analyzer can report the
    # same sentence as PROMPT_INJECTION and PROMPT_INJECTION_HIDDEN.
    plain, hidden = by_id.get("PROMPT_INJECTION"), by_id.get("PROMPT_INJECTION_HIDDEN")
    if plain and hidden and plain.snippet and plain.snippet == hidden.snippet:
        by_id["PROMPT_INJECTION_HIDDEN"] = _merge(hidden, by_id.pop("PROMPT_INJECTION"))
    return by_id


def verdict_for(score: int, settings: Settings) -> Verdict:
    if score >= settings.HIGH_RISK_MIN:
        return Verdict.HIGH_RISK
    if score >= settings.SUSPICIOUS_MIN:
        return Verdict.SUSPICIOUS
    return Verdict.NO_THREATS_FOUND


def score_findings(findings: list[Finding], settings: Settings | None = None) -> ScoreResult:
    settings = settings or get_settings()
    unique = fold_overlaps(dedupe_by_id(findings))
    weights = settings.SCORE_WEIGHTS

    score = min(100, sum(weights.get(f.severity, 0) for f in unique.values()))
    present = set(unique)
    for ids, floor in COMBOS:
        if ids <= present:
            score = max(score, floor)

    ordered = sorted(unique.values(), key=lambda f: (-_rank(f), f.id))
    return ScoreResult(score=score, verdict=verdict_for(score, settings), findings=ordered)
