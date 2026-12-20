"""Red Team runner (specs.md 8.14 runner.py, 8.15, 8.16; issue #31, F-RB-2, F-RB-5).

One round:

1. plan: pick n (technique, params) pairs. The Red Agent LLM (#30) can supply a
   planner; until then plan_samples() walks the technique table, every technique's
   default wording first, then the wording variants.
2. for each sample: build it (generators.py) -> run the Blue pipeline (the same
   sandbox analyze + scoring a user's upload gets) -> caught or missed.
   Caught = verdict is not NO_THREATS_FOUND and the technique's expected finding is
   present, or a YARA_MATCH from an active learned rule fired.
3. for each missed technique (once per round): the Rule Agent (#32) proposes a rule,
   the validator checks it (FP = 0 on the clean set), and with AUTO_ACCEPT_RULES it
   goes live. If any rule went live, the missed samples are scanned again.
4. store redteam_samples rows and the round: detection_rate is the first pass
   (what Blue caught before learning), so the scoreboard rises from round to round;
   the summary also reports the re-test result.

Samples are our own benign files, so their extracted text may go to the Rule Agent.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlmodel import Session, select

from app import orchestrator
from app.config import Settings
from app.intake import Job, claimed_extension, hand_to_sandbox, new_job_id, sanitize_name
from app.models import FileInfo, RedteamRound, RedteamSample, RuleRow
from app.redteam import generators, rule_agent
from app.redteam.clean_fixtures import extract_texts
from app.sandbox_runner import Runner
from app.scoring import score_findings

log = logging.getLogger("safegate.redteam")

N_MIN, N_MAX, N_DEFAULT = 1, 50, 10
# Waits this long for a sandbox slot per sample: a round yields to user scans, never fails on them.
SLOT_RETRIES = 30

Plan = list[tuple[str, dict[str, Any]]]
Planner = Callable[[int], Plan]


@dataclass
class SampleResult:
    technique: str
    file_name: str
    params: dict[str, Any]
    caught: bool
    verdict: str
    finding_ids: list[str]
    caught_after_retest: bool | None = None


@dataclass
class RoundSummary:
    round_id: int
    status: str = "running"  # running | done | failed
    samples: int = 0
    caught: int = 0
    missed: int = 0
    detection_rate: float = 0.0
    detection_rate_after_retest: float | None = None
    rules_added: int = 0
    rules: list[dict[str, Any]] = field(default_factory=list)
    results: list[SampleResult] = field(default_factory=list)
    error: str | None = None
    started_at: str = ""
    finished_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# --- planning ------------------------------------------------------------------


def plan_samples(n: int) -> Plan:
    """Default plan: every technique's default wording, then variant 1 of each, …"""
    plan: Plan = []
    variant = 0
    max_variants = max(t.variants for t in generators.TECHNIQUES.values())
    while len(plan) < n:
        for tid, t in generators.TECHNIQUES.items():
            if variant < t.variants:
                plan.append((tid, {"variant": variant}))
                if len(plan) == n:
                    break
        variant = (variant + 1) % max_variants
    return plan


def clean_plan(raw: Any, n: int) -> Plan:
    """Keep only allowlisted (technique, params) from a planner (the LLM's output)."""
    out: Plan = []
    for item in raw if isinstance(raw, list) else []:
        technique, params = (item if isinstance(item, (list, tuple)) and len(item) == 2
                             else (item.get("technique"), item.get("params")) if isinstance(item, dict)
                             else (None, None))
        try:
            out.append((technique, generators.validate_params(technique, params)))
        except (ValueError, TypeError):
            log.warning("red team plan: dropped %r", item)
        if len(out) == n:
            break
    return out


# --- one sample through the Blue pipeline ----------------------------------------


def scan_sample(sample: generators.Sample, settings: Settings, runner: Runner) -> tuple[str, list[str]]:
    """Build a job folder for the sample, run sandbox analyze + scoring. (verdict, finding ids)."""
    job_id = new_job_id()
    job_dir = settings.jobs_dir / job_id
    job_dir.mkdir(parents=True, exist_ok=False)
    try:
        (job_dir / "input").write_bytes(sample.data)
        (job_dir / "input").chmod(0o644)
        job = Job(
            job_id=job_id, dir=job_dir, original_name=sample.file_name,
            display_name=sanitize_name(sample.file_name), claimed_ext=claimed_extension(sample.file_name),
            size=len(sample.data), sha256=hashlib.sha256(sample.data).hexdigest(), lang="en",
            created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )
        # Same layout as app/intake.py: analyze.py reads the file name from meta.json.
        (job_dir / "meta.json").write_text(json.dumps(job.meta(), ensure_ascii=False), encoding="utf-8")
        hand_to_sandbox(job_dir)
        base = FileInfo(name=job.display_name, size=job.size, sha256=job.sha256, claimed_ext=job.claimed_ext)
        for attempt in range(SLOT_RETRIES):
            try:
                with orchestrator.sandbox_slot(settings):
                    _, findings, _, _ = orchestrator.run_analyze(job, runner, settings, base)
                break
            except orchestrator.ScannerBusy:
                if attempt == SLOT_RETRIES - 1:
                    raise
                time.sleep(1)
        scored = score_findings(findings, settings)
        return str(getattr(scored.verdict, "value", scored.verdict)), [f.id for f in scored.findings]
    finally:
        shutil.rmtree(job_dir, ignore_errors=True)


def blue_scan(sample: generators.Sample, settings: Settings, runner: Runner,
              session: Session) -> tuple[str, list[str]]:
    """Run the sample through the Blue path a user's input would take: a file goes to the
    sandbox; a message (input_mode "message") goes to the message analyzer (#45), the way
    a forwarded WhatsApp text does. No LLM review here, so rounds stay repeatable."""
    if sample.input_mode == "message":
        from app import message_analyzer
        report = message_analyzer.analyze_message(sample.data.decode("utf-8", errors="replace"),
                                                  settings, session, use_llm=False)
        scored = score_findings(report.findings, settings)
        return str(getattr(scored.verdict, "value", scored.verdict)), [f.id for f in scored.findings]
    return scan_sample(sample, settings, runner)


def learned_yara_ids(session: Session) -> set[str]:
    rows = session.exec(select(RuleRow).where(RuleRow.source == "learned", RuleRow.status == "active")).all()
    return {f"YARA_MATCH:{r.name}" for r in rows if r.kind == "yara"}


def judge(sample: generators.Sample, verdict: str, finding_ids: Sequence[str], learned: set[str]) -> bool:
    if verdict == "NO_THREATS_FOUND":
        return False
    return generators.is_caught(sample, set(finding_ids), verdict) or bool(learned & set(finding_ids))


def sample_text(sample: generators.Sample) -> str:
    """Extracted text of our own benign sample, for the Rule Agent."""
    texts = extract_texts(sample.file_name, sample.data)
    if texts:
        return "\n".join(texts)
    return sample.data.decode("utf-8", errors="ignore")


# --- a round -------------------------------------------------------------------


def start_round(session: Session) -> RedteamRound:
    row = RedteamRound()
    session.add(row)
    session.commit()
    session.refresh(row)
    return row


def complete_plan(partial: Plan, n: int) -> Plan:
    """Return exactly n valid cases, padding a partial planner result from plan_samples.

    When n can cover every technique, each technique appears at least once (keeping the
    planner's chosen params where it supplied that technique). This keeps rounds full
    and keeps planned misses such as RT_URDU_INJECTION in the demo round.
    """
    if n <= 0:
        return []
    base = clean_plan(partial, n)
    result: Plan = []
    keys: set[tuple[str, int]] = set()
    if n >= len(generators.TECHNIQUES):
        seen_techniques: set[str] = set()
        for technique, params in base:
            if technique not in seen_techniques:
                result.append((technique, params))
                seen_techniques.add(technique)
                keys.add((technique, params.get("variant", 0)))
        for technique in generators.TECHNIQUES:
            if technique not in seen_techniques:
                params = {"variant": 0}
                result.append((technique, params))
                seen_techniques.add(technique)
                keys.add((technique, 0))
    for technique, params in base:
        if len(result) >= n:
            break
        key = (technique, params.get("variant", 0))
        if key not in keys:
            result.append((technique, params))
            keys.add(key)
    for technique, params in plan_samples(n):
        if len(result) >= n:
            break
        key = (technique, params.get("variant", 0))
        if key not in keys:
            result.append((technique, params))
            keys.add(key)
    return result[:n]


def run_round(session: Session, settings: Settings, runner: Runner, round_row: RedteamRound,
              n: int = N_DEFAULT, planner: Planner | None = None,
              llm: Callable[[str, str, Settings], str] | None = None,
              on_progress: Callable[[RoundSummary], None] | None = None) -> RoundSummary:
    """Run one round end to end and store it. `llm` is passed to the Rule Agent (tests)."""
    summary = RoundSummary(round_id=round_row.id,
                           started_at=round_row.started_at.isoformat() if round_row.started_at else "")
    plan = complete_plan(clean_plan(planner(n), n) if planner else [], n)

    learned = learned_yara_ids(session)
    built: list[generators.Sample] = []
    for technique, params in plan:
        sample = generators.build(technique, params)
        verdict, ids = blue_scan(sample, settings, runner, session)
        res = SampleResult(technique, sample.file_name, dict(sample.params or {}),
                           judge(sample, verdict, ids, learned), verdict, ids)
        built.append(sample)
        summary.results.append(res)
        if on_progress:
            on_progress(summary)

    # Rule Agent: one proposal per missed technique.
    missed = [(s, r) for s, r in zip(built, summary.results) if not r.caught]
    went_live = False
    for technique in dict.fromkeys(r.technique for _, r in missed):
        sample, res = next((s, r) for s, r in missed if r.technique == technique)
        try:
            outcome = rule_agent.process_missed_sample(
                session, settings, technique, sample_text(sample),
                evidence={"verdict": res.verdict, "finding_ids": res.finding_ids}, llm=llm)
        except Exception as exc:  # noqa: BLE001 - a Rule Agent failure must not lose the round
            log.exception("rule agent failed for %s", technique)
            outcome = rule_agent.RuleOutcome("rejected", reason=f"{type(exc).__name__}: {exc}"[:200])
        summary.rules.append({
            "technique": technique, "status": outcome.status, "reason": outcome.reason[:300],
            "name": outcome.proposal.name if outcome.proposal else None,
            "kind": outcome.proposal.kind if outcome.proposal else None,
            "rule_id": outcome.rule_id, "fp_count": 0 if outcome.rule_id else None,
        })
        if outcome.status == "active":
            summary.rules_added += 1
            went_live = True

    # Re-test the misses against the new rules.
    if went_live:
        learned = learned_yara_ids(session)
        for sample, res in missed:
            verdict, ids = blue_scan(sample, settings, runner, session)
            res.caught_after_retest = judge(sample, verdict, ids, learned)

    total = len(summary.results)
    summary.samples = total
    summary.caught = sum(r.caught for r in summary.results)
    summary.missed = total - summary.caught
    summary.detection_rate = round(summary.caught / total, 4) if total else 0.0
    if went_live:
        after = sum(r.caught or bool(r.caught_after_retest) for r in summary.results)
        summary.detection_rate_after_retest = round(after / total, 4) if total else 0.0

    for res in summary.results:
        session.add(RedteamSample(round_id=round_row.id, technique=res.technique, file_name=res.file_name,
                                  caught=res.caught, finding_ids=res.finding_ids))
    round_row.samples = summary.samples
    round_row.caught = summary.caught
    round_row.missed = summary.missed
    round_row.detection_rate = summary.detection_rate
    round_row.rules_added = summary.rules_added
    session.add(round_row)
    session.commit()
    summary.status = "done"
    summary.finished_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return summary


# --- background rounds (one at a time) ---------------------------------------------

_lock = threading.Lock()
_rounds: dict[int, RoundSummary] = {}  # in-memory progress; finished rounds also live in the DB
_running: int | None = None


def current_round() -> int | None:
    return _running


def get_progress(round_id: int) -> RoundSummary | None:
    return _rounds.get(round_id)


def try_claim(round_id: int) -> bool:
    global _running
    with _lock:
        if _running is not None:
            return False
        _running = round_id
        _rounds[round_id] = RoundSummary(round_id=round_id)
        return True


def run_in_background(engine, settings: Settings, runner: Runner, round_id: int, n: int,
                      planner: Planner | None = None,
                      llm: Callable[[str, str, Settings], str] | None = None) -> None:
    """Background task body: owns its own DB session; always releases the round lock."""
    global _running
    try:
        with Session(engine) as session:
            row = session.get(RedteamRound, round_id)
            summary = run_round(session, settings, runner, row, n, planner, llm,
                                on_progress=lambda s: _rounds.__setitem__(round_id, s))
            _rounds[round_id] = summary
    except Exception as exc:  # noqa: BLE001 - report the failure to the polling UI
        log.exception("red team round %s failed", round_id)
        prev = _rounds.get(round_id) or RoundSummary(round_id=round_id)
        prev.status, prev.error = "failed", f"{type(exc).__name__}: {str(exc)[:200]}"
        _rounds[round_id] = prev
    finally:
        with _lock:
            _running = None
        while len(_rounds) > 20:  # keep memory bounded
            _rounds.pop(min(_rounds))
