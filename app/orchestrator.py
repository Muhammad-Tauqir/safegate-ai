"""Orchestrator: one uploaded file -> ScanResult (specs.md 3, 8.13; issue #6).

    analyze (sandbox) -> score -> disarm + re-scan (sandbox) -> explain (cached) -> persist -> respond

Every sandbox step runs in its own hardened container (app/sandbox_runner.py) and is
killed after SANDBOX_TIMEOUT_S. A timeout or a crash becomes a PARSE_ERROR finding,
never a 500. Only a missing Docker or sandbox image (SandboxUnavailable) stops a scan.

Whatever the sandbox writes is treated as untrusted: size-capped, no symlinks followed,
validated against the contract, unknown finding IDs dropped, and the file's name, size
and hash always come from intake, not from the sandbox.
"""

from __future__ import annotations

import json
import logging
import shutil
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError
from sqlmodel import Session

from app.config import Settings
from app.db import save_scan
from app.explain_cache import explain_cached, file_key
from app.findings import is_known, lookup
from app.intake import Job, hand_to_sandbox
from app.models import (
    DisarmInfo,
    Explanation,
    ExplanationSource,
    FileInfo,
    Finding,
    ScanResult,
    ScanType,
    Verdict,
)
from app.routes.download import cleaned_file
from app.sandbox_runner import Runner, get_runner
from app.scoring import score_findings

log = logging.getLogger("safegate.orchestrator")

ANALYZE = ["python", "-I", "/app/analyze.py"]
DISARM = ["python", "-I", "/app/disarm.py", "/job/input", "/job"]
SANDBOX_JOB = "/job"  # where the job folder is mounted inside the container
JSON_MAX_BYTES = 2 * 1024 * 1024  # evidence.json / disarm.json: anything bigger is not ours
FINDINGS_MAX = 200
REMOVED_MAX = 10

DISARMABLE = {"docx", "docm", "xlsx", "xlsm", "pdf"}  # sandbox/disarm.py (#22, #23)
LEGACY_OFFICE = {"doc", "xls", "ppt"}
PROGRAM_IDS = {"EXECUTABLE_CONTENT", "TYPE_MISMATCH", "DOUBLE_EXTENSION"}
SANDBOX_FAILURE_SEVERITY = "high"
BLOCKING_SEVERITIES = {"critical", "high"}  # a cleaned copy with these is not offered (8.13)

NOTE_PROGRAM = "This file is, or hides, a program. Do not open it: delete it."
NOTE_LEGACY = "Legacy Office file: no cleaned copy. Open it only after converting it to PDF or DOCX."
NOTE_NOTHING = "Nothing risky was found to remove."
NOTE_UNSUPPORTED = "Cleaned copies are not available for this file type."
NOTE_FAILED = "A cleaned copy could not be made for this file."
NOTE_RECHECK_FAILED = "The cleaned copy could not be re-checked, so it is not offered."
NOTE_STILL_RISKY = "The cleaned copy still contained risky content, so it is not offered."

# (verdict, score, deduped findings most severe first, "en"|"ur") -> Explanation.
# The explainer agent (#27) plugs in here; basic_explanation is the last resort.
Explain = Callable[[Verdict, int, list[Finding], str], Explanation]


class ScannerBusy(Exception):
    """No sandbox slot freed up within SANDBOX_QUEUE_WAIT_S."""


# --- sandbox slots -----------------------------------------------------------

_slot_lock = threading.Lock()
_slots: dict[int, threading.BoundedSemaphore] = {}


@contextmanager
def sandbox_slot(settings: Settings) -> Iterator[None]:
    """At most SANDBOX_MAX_CONCURRENT scans use the sandbox at once (memory on a small VM)."""
    size = max(1, settings.SANDBOX_MAX_CONCURRENT)
    with _slot_lock:
        sem = _slots.setdefault(size, threading.BoundedSemaphore(size))
    if not sem.acquire(timeout=settings.SANDBOX_QUEUE_WAIT_S):
        raise ScannerBusy
    try:
        yield
    finally:
        sem.release()


# --- reading what the sandbox wrote -----------------------------------------


def read_untrusted_json(path: Path) -> object | None:
    """JSON the sandbox wrote, or None if missing, a symlink, too big or not JSON."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > JSON_MAX_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def system_finding(detail: str, location: str = "sandbox", severity: str | None = None) -> Finding:
    spec = lookup("PARSE_ERROR")
    return Finding(id="PARSE_ERROR", category=spec.category, severity=severity or spec.severity,
                   title=spec.title, detail=detail, location=location)


def sandbox_failure(detail: str) -> Finding:
    """The whole sandbox gave no results (timeout, killed for memory, no evidence).

    Raised to high, so the file scores SUSPICIOUS: a file that stalls or crashes the
    scanner must never come back as NO_THREATS_FOUND. One failed check inside the
    sandbox stays a low PARSE_ERROR (sandbox/analyze.py).
    """
    return system_finding(detail, severity=SANDBOX_FAILURE_SEVERITY)


def _short(value: object, limit: int = 100) -> str | None:
    return str(value)[:limit] if isinstance(value, str) and value else None


def parse_evidence(raw: object, base: FileInfo) -> tuple[FileInfo, list[Finding], list[str], bool]:
    """Pull file info, findings and checks_run out of evidence.json.

    Returns (file, findings, checks_run, ok). ok is False when the file was not usable.
    """
    if not isinstance(raw, dict) or not isinstance(raw.get("findings"), list):
        return base, [sandbox_failure("The scan could not finish, so this file was not fully checked.")], [], False

    file_raw = raw.get("file") if isinstance(raw.get("file"), dict) else {}
    file = base.model_copy(update={
        "detected_mime": _short(file_raw.get("detected_mime")),
        "detected_ext": _short(file_raw.get("detected_ext"), 10),
    })

    findings: list[Finding] = []
    for item in raw["findings"][:FINDINGS_MAX]:
        try:
            f = Finding.model_validate(item)
        except ValidationError:
            log.warning("dropped a malformed finding from the sandbox")
            continue
        if not is_known(f.id):
            log.warning("dropped unknown finding id %r from the sandbox", f.id[:60])
            continue
        findings.append(f)

    checks = raw.get("checks_run") if isinstance(raw.get("checks_run"), list) else []
    checks_run = [c[:40] for c in checks if isinstance(c, str)][:20]
    return file, findings, checks_run, True


def run_analyze(job: Job, runner: Runner, settings: Settings, base: FileInfo,
                subdir: str = "", step: str = "analyze") -> tuple[FileInfo, list[Finding], list[str], bool]:
    """Run sandbox/analyze.py on <job>/<subdir>/input. ok is False on timeout or no evidence."""
    rel = f"{subdir}/" if subdir else ""
    out = job.dir / rel / "evidence.json"
    result = runner.run(job.dir, [*ANALYZE, f"{SANDBOX_JOB}/{rel}input", f"{SANDBOX_JOB}/{rel}evidence.json"], step)
    if result.timed_out:
        limit = f"{settings.SANDBOX_TIMEOUT_S:g}"
        return base, [sandbox_failure(f"The scan took longer than {limit} seconds and was stopped.")], [], False
    if result.returncode != 0:
        log.warning("sandbox %s exited %s: %s", step, result.returncode, result.stderr[-300:])
    return parse_evidence(read_untrusted_json(out), base)


# --- disarm + re-scan --------------------------------------------------------


def disarm_note(file: FileInfo, findings: list[Finding], verdict: Verdict | str) -> str | None:
    """Why there is no cleaned copy, or None when disarm should run."""
    if PROGRAM_IDS & {f.id for f in findings}:
        return NOTE_PROGRAM
    ext = file.detected_ext  # never the claimed extension: that is the attacker's choice
    if ext in LEGACY_OFFICE:
        return NOTE_LEGACY
    if ext not in DISARMABLE:
        return NOTE_UNSUPPORTED
    if verdict == Verdict.NO_THREATS_FOUND.value:
        return NOTE_NOTHING
    return None


def _removed_list(raw: object) -> list[str]:
    items = raw.get("removed") if isinstance(raw, dict) else None
    if not isinstance(items, list):
        return []
    return [s[:60] for s in items if isinstance(s, str) and s][:REMOVED_MAX]


def disarm_and_rescan(job: Job, file: FileInfo, findings: list[Finding], verdict: Verdict | str,
                      runner: Runner, settings: Settings) -> DisarmInfo:
    note = disarm_note(file, findings, verdict)
    if note:
        return DisarmInfo(available=False, note=note)

    result = runner.run(job.dir, DISARM, "disarm")
    cleaned = None if result.timed_out or result.returncode != 0 else cleaned_file(job.dir)
    if cleaned is None:
        log.warning("disarm gave no cleaned file (exit %s, timeout %s): %s",
                    result.returncode, result.timed_out, result.stderr[-300:])
        return DisarmInfo(available=False, note=NOTE_FAILED)
    removed = _removed_list(read_untrusted_json(job.dir / "disarm.json"))

    # Re-scan in a folder of its own, with the cleaned file's own name, so the re-scan
    # does not compare a .docx against the original's claimed .docm.
    ext = cleaned.suffix.lstrip(".")
    rdir = job.dir / "rescan"
    rdir.mkdir(exist_ok=True)
    shutil.copyfile(cleaned, rdir / "input")
    name = f"cleaned.{ext}"
    (rdir / "meta.json").write_text(json.dumps({
        "job_id": job.job_id, "original_name": name, "display_name": name, "claimed_ext": ext,
    }), encoding="utf-8")
    hand_to_sandbox(rdir)

    base = FileInfo(name=name, size=cleaned.stat().st_size, sha256="", claimed_ext=ext)
    _, rfindings, _, ok = run_analyze(job, runner, settings, base, subdir="rescan", step="rescan")
    rescored = score_findings(rfindings, settings)
    if not ok:
        return DisarmInfo(available=False, removed=removed, note=NOTE_RECHECK_FAILED)
    if any(f.severity in BLOCKING_SEVERITIES for f in rescored.findings):
        return DisarmInfo(available=False, removed=removed, rescan_verdict=rescored.verdict, note=NOTE_STILL_RISKY)
    return DisarmInfo(available=True, removed=removed, rescan_verdict=rescored.verdict,
                      download_url=f"/api/download/{job.job_id}")


# --- explanation -------------------------------------------------------------

_SUMMARY = {
    "en": {
        "HIGH_RISK": "This file shows strong signs of being dangerous.",
        "SUSPICIOUS": "This file has some warning signs. Be careful with it.",
        "NO_THREATS_FOUND": "The checks that ran found no threats in this file. Still use normal caution.",
    },
    "ur": {
        "HIGH_RISK": "اس فائل میں خطرے کی واضح نشانیاں ملی ہیں۔",
        "SUSPICIOUS": "اس فائل میں کچھ مشکوک نشانیاں ملی ہیں۔ احتیاط کریں۔",
        "NO_THREATS_FOUND": "چلائے گئے چیکس میں اس فائل میں کوئی خطرہ نہیں ملا۔ پھر بھی عام احتیاط برتیں۔",
    },
}
_ACTIONS = {
    "en": {
        "HIGH_RISK": ["Do not open the original file.", "Delete it, or ask the sender to confirm they sent it."],
        "SUSPICIOUS": ["Open it only if you trust the sender.", "Use the cleaned copy if one is offered."],
        "NO_THREATS_FOUND": ["Stay careful with files from people you do not know."],
    },
    "ur": {
        "HIGH_RISK": ["اصل فائل نہ کھولیں۔", "اسے ڈیلیٹ کر دیں، یا بھیجنے والے سے تصدیق کریں۔"],
        "SUSPICIOUS": ["اسے صرف تب کھولیں جب آپ کو بھیجنے والے پر بھروسہ ہو۔", "اگر صاف شدہ کاپی دستیاب ہو تو وہی استعمال کریں۔"],
        "NO_THREATS_FOUND": ["نامعلوم لوگوں کی فائلوں کے ساتھ محتاط رہیں۔"],
    },
}
_NO_REASONS = {"en": "No risky content was found by the checks that ran.",
               "ur": "چلائے گئے چیکس میں کوئی خطرناک چیز نہیں ملی۔"}


def basic_explanation(verdict: Verdict | str, score: int, findings: list[Finding], lang: str) -> Explanation:
    """Built-in fallback until the explainer (#27) and its templates (#28) land. No LLM."""
    lang = lang if lang in _SUMMARY else "en"
    v = Verdict(verdict).value
    reasons = [f.title for f in findings[:3]] or [_NO_REASONS[lang]]
    return Explanation(language=lang, summary=_SUMMARY[lang][v], reasons=reasons,
                       actions=_ACTIONS[lang][v], source=ExplanationSource.template)


def _explain(explain: Explain, verdict: Verdict | str, score: int, findings: list[Finding], lang: str) -> Explanation:
    try:
        return explain(verdict, score, findings, lang)
    except Exception:  # noqa: BLE001 - an explainer failure must never fail the scan
        log.exception("explainer failed; using the basic explanation")
        return basic_explanation(verdict, score, findings, lang)


# --- the pipeline ------------------------------------------------------------


def scan_file(job: Job, session: Session, settings: Settings,
              runner: Runner | None = None, explain: Explain | None = None) -> ScanResult:
    """Run the full pipeline for an uploaded file and store the result.

    Raises ScannerBusy (no free sandbox slot) or SandboxUnavailable (no Docker / image).
    """
    runner = runner or get_runner()
    started = time.monotonic()
    base = FileInfo(name=job.display_name, size=job.size, sha256=job.sha256, claimed_ext=job.claimed_ext)

    with sandbox_slot(settings):
        file, findings, checks_run, _ = run_analyze(job, runner, settings, base)
        scored = score_findings(findings, settings)
        disarm = disarm_and_rescan(job, file, scored.findings, scored.verdict, runner, settings)

    # Same file + same evidence + same language -> the stored LLM explanation (demo files, #13).
    explanation = explain_cached(
        session, file_key(job.sha256), job.lang, scored.verdict, scored.score, scored.findings,
        lambda: _explain(explain or basic_explanation, scored.verdict, scored.score, scored.findings, job.lang),
    )
    result = ScanResult(
        job_id=job.job_id,
        type=ScanType.file,
        verdict=scored.verdict,
        score=scored.score,
        findings=scored.findings,
        explanation=explanation,
        file=file,
        disarm=disarm,
        checks_run=checks_run,
        created_at=datetime.now(timezone.utc),
    )
    save_scan(session, result)
    log.info("scan %s: %s %d in %.1f s", job.job_id, result.verdict, result.score, time.monotonic() - started)
    return result
