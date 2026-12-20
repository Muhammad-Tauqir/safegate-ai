"""Evaluate SafeGate AI detection and false-positive rates (specs.md 10; issue #43).

Runs the real file pipeline for the risky sample set and the committed clean set:

    risky sample -> job folder -> hardened sandbox container (/app/analyze.py)
                 -> app/orchestrator.parse_evidence + app/scoring.score_findings
    clean sample -> same pipeline

Message and link samples are passed to app.message_analyzer / app.link_analyzer when
those modules exist (#44, #45). Until then they are reported as misses with a gap note.

    python scripts/eval.py                    # print metrics + table, write docs/eval_results.md
    python scripts/eval.py --no-write         # print only
    python scripts/eval.py --out other.md     # write somewhere else

Run from the repository root with the app dependencies installed and the sandbox image
built (`docker build -t safegate-sandbox:latest ./sandbox`). The generated risky files
are not committed; build them first if testdata/risky/generated/ is empty:

    docker run --rm -v "$PWD":/repo -w /repo safegate-sandbox:latest python scripts/build_testdata.py

Exit codes: 0 when every target is met, 1 when the evaluation ran but a target/policy
was missed (or a clean file was flagged), 2 on a setup error (missing fixtures, bad
ground truth, Docker/sandbox unavailable).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import re
import sys
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Callable, Protocol

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))  # so `python scripts/eval.py` finds app/

from app.config import Settings, get_settings  # noqa: E402
from app.findings import is_known  # noqa: E402
from app.intake import Job, claimed_extension, hand_to_sandbox, sanitize_name  # noqa: E402
from app.models import FileInfo, Finding, Verdict  # noqa: E402
from app.orchestrator import run_analyze  # noqa: E402
from app.scoring import score_findings  # noqa: E402
from app.sandbox_runner import DockerRunner, Runner, SandboxUnavailable  # noqa: E402

TESTDATA_DIR = ROOT / "testdata"
EXPECTED_PATH = TESTDATA_DIR / "expected.json"
CLEAN_DIR = TESTDATA_DIR / "clean"
DEFAULT_OUT = ROOT / "docs" / "eval_results.md"

DETECTION_TARGET_PCT = 90
FP_TARGET_PCT = 5

# Documented clean-set exception (testdata/clean/README.md, specs.md 10): this docx
# deliberately quotes one prompt-injection classroom example and may be SUSPICIOUS.
ALLOWED_SUSPICIOUS = frozenset({"academic_prompt_injection.docx"})
CLEAN_NON_FIXTURES = frozenset({"README.md", ".gitkeep"})
CLEAN_VERDICTS = {v.value for v in Verdict}
URL_RE = re.compile(r"https?://[^\s<>\"'()]+")

_ISSUE_NUMBERS = {"message": "#45", "link": "#44"}
_ISSUE_OWNERS = {
    "message": "#45 (message / scam analyzer)",
    "link": "#44 (link analyzer)",
}


# --------------------------------------------------------------------------- ground truth


@dataclass(frozen=True)
class RiskyCase:
    file: str  # POSIX path relative to testdata/, e.g. risky/generated/report.pdf
    input_mode: str  # file | message | link
    required: tuple[str, ...]
    verdict_not: str
    expected_miss: bool
    technique: str
    note: str = ""


@dataclass(frozen=True)
class GroundTruth:
    accept_stronger: dict[str, tuple[str, ...]]
    cases: tuple[RiskyCase, ...]


def _string_list(value: object, what: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"{what} must be a list of non-empty strings")
    return tuple(value)


def load_expected(path: Path = EXPECTED_PATH) -> GroundTruth:
    """Load and validate testdata/expected.json (the risky set; demo is not scored)."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("expected.json must contain an object")
    accept_raw = raw.get("accept_stronger", {})
    if not isinstance(accept_raw, dict):
        raise ValueError("accept_stronger must be an object")
    accept: dict[str, tuple[str, ...]] = {}
    for weaker, stronger in accept_raw.items():
        if not is_known(weaker):
            raise ValueError(f"accept_stronger has unknown finding id {weaker!r}")
        ids = _string_list(stronger, f"accept_stronger[{weaker!r}]")
        for fid in ids:
            if not is_known(fid):
                raise ValueError(f"accept_stronger has unknown finding id {fid!r}")
        accept[weaker] = ids

    risky_raw = raw.get("risky")
    if not isinstance(risky_raw, list):
        raise ValueError("expected.json must have a risky list")
    cases: list[RiskyCase] = []
    for i, item in enumerate(risky_raw):
        if not isinstance(item, dict):
            raise ValueError(f"risky[{i}] must be an object")
        file = item.get("file")
        if not isinstance(file, str) or not file:
            raise ValueError(f"risky[{i}].file must be a non-empty string")
        rel = PurePosixPath(file)
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError(f"risky[{i}].file must be relative to testdata/: {file!r}")
        mode = item.get("input_mode")
        if mode not in {"file", "message", "link"}:
            raise ValueError(f"risky[{i}].input_mode is invalid: {mode!r}")
        required = _string_list(item.get("required_findings"), f"risky[{i}].required_findings")
        if not required:
            raise ValueError(f"risky[{i}].required_findings must not be empty")
        for fid in required:
            if not is_known(fid):
                raise ValueError(f"risky[{i}] has unknown finding id {fid!r}")
        verdict_not = item.get("verdict_not")
        if verdict_not not in CLEAN_VERDICTS:
            raise ValueError(f"risky[{i}].verdict_not is invalid: {verdict_not!r}")
        technique = item.get("technique")
        if not isinstance(technique, str) or not technique:
            raise ValueError(f"risky[{i}].technique must be a non-empty string")
        expected_miss = item.get("expected_miss", False)
        if not isinstance(expected_miss, bool):
            raise ValueError(f"risky[{i}].expected_miss must be a boolean")
        note = item.get("note", "")
        if not isinstance(note, str):
            raise ValueError(f"risky[{i}].note must be a string")
        cases.append(RiskyCase(file, mode, required, verdict_not, expected_miss, technique, note))
    return GroundTruth(accept_stronger=accept, cases=tuple(cases))


def clean_fixture_files(clean_dir: Path = CLEAN_DIR) -> tuple[Path, ...]:
    """The committed clean files, sorted, excluding README.md and dotfiles."""
    if not clean_dir.is_dir():
        raise ValueError(f"clean fixture directory not found: {clean_dir}")
    files = tuple(sorted(
        p for p in clean_dir.iterdir()
        if p.is_file() and p.name not in CLEAN_NON_FIXTURES and not p.name.startswith(".")
    ))
    if not files:
        raise ValueError(f"no clean fixture files in {clean_dir}")
    return files


def resolve_fixture(testdata_dir: Path, relative: str) -> Path:
    """Resolve a ground-truth path and make sure it stays inside testdata/."""
    root = testdata_dir.resolve()
    path = (root / relative).resolve()
    if not path.is_relative_to(root):
        raise ValueError(f"fixture path escapes testdata/: {relative!r}")
    return path


# --------------------------------------------------------------------------- observations


@dataclass(frozen=True)
class Observation:
    """What one scan observed, after scoring (deduped/folded finding IDs)."""

    findings: tuple[str, ...] = ()
    verdict: str = Verdict.NO_THREATS_FOUND.value
    score: int = 0
    error: str | None = None  # gap/unavailability note, never a user-facing finding


class ScanFn(Protocol):
    def __call__(self, path: Path, display_name: str, input_mode: str) -> Observation: ...


@dataclass(frozen=True)
class CaseResult:
    case: RiskyCase
    observation: Observation
    caught: bool
    missing_required: tuple[str, ...] = ()


@dataclass(frozen=True)
class CleanResult:
    name: str
    observation: Observation
    false_positive: bool
    policy_ok: bool
    unexpected_fp: bool


@dataclass(frozen=True)
class Evaluation:
    risky: tuple[CaseResult, ...]
    clean: tuple[CleanResult, ...]

    @property
    def risky_total(self) -> int:
        return len(self.risky)

    @property
    def caught(self) -> int:
        return sum(1 for r in self.risky if r.caught)

    @property
    def missed(self) -> tuple[CaseResult, ...]:
        return tuple(r for r in self.risky if not r.caught)

    @property
    def clean_total(self) -> int:
        return len(self.clean)

    @property
    def fp_count(self) -> int:
        return sum(1 for r in self.clean if r.false_positive)

    @property
    def unexpected_fp_count(self) -> int:
        return sum(1 for r in self.clean if r.unexpected_fp)

    @property
    def clean_policy_failures(self) -> tuple[CleanResult, ...]:
        return tuple(r for r in self.clean if not r.policy_ok)

    @property
    def detection_ok(self) -> bool:
        return self.caught * 100 >= DETECTION_TARGET_PCT * self.risky_total

    @property
    def fp_ok(self) -> bool:
        return self.fp_count * 100 <= FP_TARGET_PCT * self.clean_total

    @property
    def policy_ok(self) -> bool:
        return not self.clean_policy_failures

    @property
    def ok(self) -> bool:
        return self.detection_ok and self.fp_ok and self.policy_ok


def judge_risky(case: RiskyCase, obs: Observation,
                accept_stronger: dict[str, tuple[str, ...]]) -> CaseResult:
    """A risky sample passes when every required finding is present and verdict != verdict_not."""
    found = set(obs.findings)
    missing = tuple(
        required for required in case.required
        if not ({required, *accept_stronger.get(required, ())} & found)
    )
    caught = not missing and obs.verdict != case.verdict_not and obs.error is None
    return CaseResult(case, obs, caught, missing)


def judge_clean(name: str, obs: Observation,
                allowed_suspicious: frozenset[str] = ALLOWED_SUSPICIOUS) -> CleanResult:
    """Flag false positives and check the clean-set expectations.

    A clean file is counted as a false positive when it produces any finding, any
    non-NO_THREATS_FOUND verdict, or a scanner error. The academic doc is allowed to
    be SUSPICIOUS (but never HIGH_RISK); all other files must be completely clean.
    """
    alerted = bool(obs.error) or bool(obs.findings) or obs.verdict != Verdict.NO_THREATS_FOUND.value
    if name in allowed_suspicious:
        policy_ok = obs.error is None and obs.verdict in {
            Verdict.NO_THREATS_FOUND.value,
            Verdict.SUSPICIOUS.value,
        }
    else:
        policy_ok = (
            obs.error is None
            and obs.verdict == Verdict.NO_THREATS_FOUND.value
            and not obs.findings
        )
    unexpected = alerted and not (name in allowed_suspicious and policy_ok)
    return CleanResult(name, obs, alerted, policy_ok, unexpected)


def evaluate(ground_truth: GroundTruth, testdata_dir: Path, clean_files: tuple[Path, ...],
             scan: ScanFn) -> Evaluation:
    """Score every risky case and clean file with the supplied scanner."""
    risky = []
    for case in ground_truth.cases:
        path = resolve_fixture(testdata_dir, case.file)
        obs = scan(path, PurePosixPath(case.file).name, case.input_mode)
        risky.append(judge_risky(case, obs, ground_truth.accept_stronger))
    clean = []
    for path in clean_files:
        obs = scan(path, path.name, "file")
        clean.append(judge_clean(path.name, obs))
    return Evaluation(tuple(risky), tuple(clean))


# --------------------------------------------------------------------------- real scanner


def _unavailable(message: str) -> Observation:
    return Observation(
        findings=(),
        verdict=Verdict.NO_THREATS_FOUND.value,
        score=0,
        error=message,
    )


def scan_file_in_sandbox(path: Path, settings: Settings, runner: Runner) -> Observation:
    """Scan one file exactly as /api/scan/file does up to scoring.

    Creates a temporary job folder (same layout as app/intake.py), runs the hardened
    sandbox (/app/analyze.py), validates evidence via orchestrator.parse_evidence, and
    scores with app/scoring.py. No disarm, explanation, or database writes happen.
    """
    data = path.read_bytes()
    job_id = uuid.uuid4().hex[:12]
    digest = hashlib.sha256(data).hexdigest()
    display_name = sanitize_name(path.name)
    claimed = claimed_extension(path.name)
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    with tempfile.TemporaryDirectory(prefix="safegate-eval-") as tmp:
        root = Path(tmp)
        hand_to_sandbox(root)  # uid 1000 in the container must traverse the temp folder
        job_dir = root / job_id
        job_dir.mkdir()
        (job_dir / "input").write_bytes(data)
        os.chmod(job_dir / "input", 0o644)
        job = Job(
            job_id=job_id,
            dir=job_dir,
            original_name=path.name,
            display_name=display_name,
            claimed_ext=claimed,
            size=len(data),
            sha256=digest,
            lang="en",
            created_at=created_at,
        )
        (job_dir / "meta.json").write_text(
            json.dumps(job.meta(), ensure_ascii=False, indent=2), encoding="utf-8"
        )
        hand_to_sandbox(job_dir)

        base = FileInfo(name=display_name, size=len(data), sha256=digest, claimed_ext=claimed)
        _, findings, _, ok = run_analyze(job, runner, settings, base)
        scored = score_findings(findings, settings)
        error = None
        if not ok:
            error = next(
                (f.detail for f in findings if f.id == "PARSE_ERROR"),
                "sandbox produced no usable evidence",
            )
        return Observation(
            findings=tuple(f.id for f in scored.findings),
            verdict=scored.verdict.value,
            score=scored.score,
            error=error,
        )


def _findings_from_result(result: object) -> list[Finding]:
    """Accept a ScanResult-like object/dict, or a list of Finding/dict objects."""
    if isinstance(result, (list, tuple)):
        raw = result
    elif isinstance(result, dict):
        raw = result.get("findings", [])
    else:
        raw = getattr(result, "findings", None)
    if not isinstance(raw, (list, tuple)):
        raise TypeError("analyzer result has no findings list")
    findings: list[Finding] = []
    for item in raw:
        if isinstance(item, Finding):
            findings.append(item)
        elif isinstance(item, dict):
            findings.append(Finding.model_validate(item))
        else:
            raise TypeError(f"unsupported finding type: {type(item).__name__}")
    return findings


def _observation_from_result(result: object) -> Observation:
    scored = score_findings(_findings_from_result(result))
    return Observation(
        findings=tuple(f.id for f in scored.findings),
        verdict=scored.verdict.value,
        score=scored.score,
    )


def _app_analyzer(module_name: str, function_names: tuple[str, ...], *args: object,
                  issue: str) -> Observation:
    """Call an app-side analyzer when it exists; report a clear gap otherwise."""
    try:
        module = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        if exc.name == module_name or exc.name.startswith(module_name + "."):
            return _unavailable(f"{module_name} is not implemented yet ({issue})")
        return _unavailable(f"{module_name} could not import: missing {exc.name}")
    except Exception as exc:  # noqa: BLE001 - a broken analyzer is a gap, not a crash
        return _unavailable(f"{module_name} could not import: {type(exc).__name__}")

    fn: Callable[..., object] | None = None
    for name in function_names:
        candidate = getattr(module, name, None)
        if callable(candidate):
            fn = candidate
            break
    if fn is None:
        expected = " / ".join(function_names)
        return _unavailable(f"{module_name} exposes none of {expected} ({issue})")
    try:
        result = fn(*args)
        return _observation_from_result(result)
    except Exception as exc:  # noqa: BLE001 - report a gap and keep evaluating
        return _unavailable(f"{module_name}.{fn.__name__} failed: {type(exc).__name__}")


def scan_message_text(path: Path) -> Observation:
    text = path.read_text(encoding="utf-8")
    return _app_analyzer(
        "app.message_analyzer",
        ("analyze_message", "scan_message", "analyze_text", "analyze"),
        text,
        issue=_ISSUE_NUMBERS["message"],
    )


def scan_link_text(path: Path) -> Observation:
    text = path.read_text(encoding="utf-8")
    match = URL_RE.search(text)
    if not match:
        return _unavailable("link sample contains no URL")
    return _app_analyzer(
        "app.link_analyzer",
        ("analyze_url", "scan_url", "analyze"),
        match.group(0),
        issue=_ISSUE_NUMBERS["link"],
    )


def sandbox_scanner(settings: Settings, runner: Runner) -> ScanFn:
    """Return the default ScanFn used by the CLI: sandbox files + app analyzers."""
    def scan(path: Path, display_name: str, input_mode: str) -> Observation:
        if input_mode == "file":
            return scan_file_in_sandbox(path, settings, runner)
        if input_mode == "message":
            return scan_message_text(path)
        if input_mode == "link":
            return scan_link_text(path)
        return _unavailable(f"unknown input mode: {input_mode!r}")

    return scan


# --------------------------------------------------------------------------- report


def _pct(n: int, d: int) -> str:
    return f"{(100.0 * n / d):.1f}%" if d else "0.0%"


def _status(ok: bool) -> str:
    return "PASS" if ok else "FAIL"


def _code_list(ids: tuple[str, ...] | list[str]) -> str:
    return ", ".join(f"`{fid}`" for fid in ids) if ids else "none"


def _cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _risky_row_notes(result: CaseResult) -> str:
    parts: list[str] = []
    if result.missing_required:
        parts.append(f"Missing required: {_code_list(result.missing_required)}")
    if result.observation.verdict == result.case.verdict_not:
        if not result.missing_required and result.observation.findings:
            parts.append(
                f"Required finding(s) present, but score {result.observation.score} "
                f"gives verdict {result.case.verdict_not}"
            )
        else:
            parts.append(
                f"Verdict is {result.case.verdict_not} (score {result.observation.score})"
            )
    if result.observation.error:
        parts.append(f"Gap: {result.observation.error}")
    if result.case.expected_miss:
        if result.caught:
            note = "Ground truth still marks expected_miss (now detected)"
            if result.case.note:
                note += f"; {result.case.note}"
            parts.append(note)
        else:
            note = "Known expected miss"
            if result.case.note:
                note += f": {result.case.note}"
            parts.append(note)
    return "; ".join(parts) if parts else "—"


def _clean_notes(result: CleanResult) -> str:
    parts: list[str] = []
    if result.name in ALLOWED_SUSPICIOUS:
        if result.policy_ok:
            parts.append("Documented academic near-miss (allowed up to SUSPICIOUS)")
        else:
            parts.append("Policy violation: academic near-miss must be at most SUSPICIOUS")
    elif not result.policy_ok:
        parts.append("Policy violation: expected NO_THREATS_FOUND with no findings")
    if result.observation.error:
        parts.append(f"Gap: {result.observation.error}")
    return "; ".join(parts) if parts else "—"


def _gap_line(result: CaseResult) -> str:
    case = result.case
    bits: list[str] = []
    if result.missing_required:
        bits.append(f"missing {_code_list(result.missing_required)}")
    if result.observation.verdict == case.verdict_not:
        if not result.missing_required and result.observation.findings:
            bits.append(
                f"required findings present, but score {result.observation.score} "
                f"still gives verdict {case.verdict_not} (scoring threshold / ground-truth gap)"
            )
        else:
            bits.append(f"verdict {case.verdict_not} (score {result.observation.score})")
    if result.observation.error:
        bits.append(result.observation.error)
    if case.expected_miss:
        owner = "#33 (Urdu / Roman Urdu injection patterns)"
    else:
        owner = _ISSUE_OWNERS.get(case.input_mode, "scoring / file-analyzer owners (R1/R2/R3)")
    detail = "; ".join(bits)
    return f"- `{case.technique}` (`{case.file}`, {case.input_mode}): {detail}. Owner: {owner}."


def render_markdown(ev: Evaluation) -> str:
    lines: list[str] = []
    lines.append("# Evaluation results")
    lines.append("")
    lines.append(
        "Generated by `scripts/eval.py` against `testdata/expected.json` "
        f"({ev.risky_total} risky techniques) and `testdata/clean/` "
        f"({ev.clean_total} clean files). Rerun the script after changing analyzers "
        "or scoring; do not edit the numbers by hand."
    )
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Result | Target | Status |")
    lines.append("|---|---:|---:|---|")
    lines.append(
        f"| Detection rate (risky set) | {ev.caught}/{ev.risky_total} "
        f"({_pct(ev.caught, ev.risky_total)}) | >= {DETECTION_TARGET_PCT}% | "
        f"{_status(ev.detection_ok)} |"
    )
    lines.append(
        f"| False-positive rate (clean set) | {ev.fp_count}/{ev.clean_total} "
        f"({_pct(ev.fp_count, ev.clean_total)}) | <= {FP_TARGET_PCT}% | "
        f"{_status(ev.fp_ok)} |"
    )
    non_exempt = sum(1 for r in ev.clean if r.name not in ALLOWED_SUSPICIOUS)
    lines.append(
        f"| Unexpected clean false positives | {ev.unexpected_fp_count}/{non_exempt} "
        f"({_pct(ev.unexpected_fp_count, non_exempt)}) | 0 | "
        f"{_status(ev.unexpected_fp_count == 0)} |"
    )
    lines.append(
        f"| Clean-set policy | {_status(ev.policy_ok)} | documented exceptions only | "
        f"{_status(ev.policy_ok)} |"
    )
    lines.append("")

    overall = "PASS" if ev.ok else "FAIL"
    if ev.ok:
        lines.append("**Overall: PASS** — detection and false-positive targets are met.")
    else:
        reasons = []
        if not ev.detection_ok:
            reasons.append(
                f"detection {ev.caught}/{ev.risky_total} is below {DETECTION_TARGET_PCT}%"
            )
        if not ev.fp_ok:
            reasons.append(
                f"FP {ev.fp_count}/{ev.clean_total} is above {FP_TARGET_PCT}%"
            )
        if not ev.policy_ok:
            reasons.append("clean-set policy violated")
        lines.append(f"**Overall: FAIL** — {'; '.join(reasons)}. See Gaps and follow-up.")
    lines.append("")

    lines.append("## Per-technique results")
    lines.append("")
    lines.append(
        "| Technique | Sample | Mode | Required findings | Result | Findings returned | Notes |"
    )
    lines.append("|---|---|---|---|---|---|---|")
    for result in ev.risky:
        case = result.case
        lines.append(
            "| `{}` | `{}` | {} | {} | {} | {} | {} |".format(
                _cell(case.technique),
                _cell(PurePosixPath(case.file).name),
                _cell(case.input_mode),
                _cell(_code_list(case.required)),
                "PASS" if result.caught else "MISS",
                _cell(_code_list(result.observation.findings)),
                _cell(_risky_row_notes(result)),
            )
        )
    lines.append("")

    lines.append("## Clean-set results")
    lines.append("")
    lines.append(
        f"- **False positives** (any finding, non-NO_THREATS_FOUND verdict, or scan gap): "
        f"{ev.fp_count}/{ev.clean_total} ({_pct(ev.fp_count, ev.clean_total)}); "
        f"target <= {FP_TARGET_PCT}%: **{_status(ev.fp_ok)}**."
    )
    lines.append(
        f"- **Unexpected false positives** (outside the documented academic near-miss): "
        f"{ev.unexpected_fp_count}/{non_exempt} ({_pct(ev.unexpected_fp_count, non_exempt)})."
    )
    lines.append(
        "- **Policy:** " + (
            "PASS — the academic docx is at most SUSPICIOUS; every other clean file "
            "has zero findings and NO_THREATS_FOUND."
            if ev.policy_ok else
            "FAIL — see flagged files below."
        )
    )
    lines.append("")
    flagged = [r for r in ev.clean if r.false_positive]
    if not flagged:
        lines.append("No clean files were flagged.")
    else:
        lines.append("| Flagged file | Verdict | Score | Findings | Notes |")
        lines.append("|---|---|---:|---|---|")
        for result in flagged:
            obs = result.observation
            lines.append(
                f"| `{_cell(result.name)}` | {_cell(obs.verdict)} | {obs.score} | "
                f"{_cell(_code_list(obs.findings))} | {_cell(_clean_notes(result))} |"
            )
    lines.append("")

    lines.append("## Gaps and follow-up")
    lines.append("")
    if ev.missed:
        for result in ev.missed:
            lines.append(_gap_line(result))
    else:
        lines.append("No risky techniques were missed.")
    for result in ev.clean_policy_failures:
        if not result.false_positive:
            lines.append(
                f"- `{result.name}` clean-set policy violation: {_clean_notes(result)}."
            )
    lines.append("")

    lines.append(
        "Notes: a risky sample passes when every required finding is present (with "
        "`accept_stronger` mappings from `expected.json`) and the verdict is not "
        "`NO_THREATS_FOUND`. Extra findings are allowed. A clean file is counted as a "
        "false positive when any finding is emitted, the verdict is not "
        "`NO_THREATS_FOUND`, or the scan reports a gap; the academic near-miss is the "
        "one documented exception allowed to be SUSPICIOUS."
    )
    lines.append("")
    return "\n".join(lines)


def _plain(text: str) -> str:
    """Console output: same note without Markdown backticks."""
    return text.replace("`", "")


def render_console(ev: Evaluation, out_path: Path | None = None) -> str:
    lines: list[str] = []
    non_exempt = sum(1 for r in ev.clean if r.name not in ALLOWED_SUSPICIOUS)
    lines.append(
        f"Detection rate: {ev.caught}/{ev.risky_total} ({_pct(ev.caught, ev.risky_total)}) "
        f"target >= {DETECTION_TARGET_PCT}%: {_status(ev.detection_ok)}"
    )
    lines.append(
        f"FP rate:        {ev.fp_count}/{ev.clean_total} ({_pct(ev.fp_count, ev.clean_total)}) "
        f"target <= {FP_TARGET_PCT}%: {_status(ev.fp_ok)}"
    )
    lines.append(
        f"Unexpected FPs: {ev.unexpected_fp_count}/{non_exempt} "
        f"({_pct(ev.unexpected_fp_count, non_exempt)})"
    )
    lines.append(f"Overall:        {_status(ev.ok)}")
    lines.append("")
    lines.append("Per-technique table:")
    width_res = max(4, *(len(r.case.technique) for r in ev.risky)) if ev.risky else 4
    width_sample = max(6, *(len(PurePosixPath(r.case.file).name) for r in ev.risky)) if ev.risky else 6
    lines.append(f"  {'Result':<5}  {'Technique':<{width_res}}  {'Sample':<{width_sample}}  Findings / notes")
    for result in ev.risky:
        status = "PASS" if result.caught else "MISS"
        sample = PurePosixPath(result.case.file).name
        detail = ", ".join(result.observation.findings) if result.observation.findings else "none"
        if not result.caught:
            notes = _plain(_risky_row_notes(result))
            detail = f"{detail}; {notes}" if result.observation.findings else notes
        lines.append(f"  {status:<5}  {result.case.technique:<{width_res}}  {sample:<{width_sample}}  {detail}")
    if ev.clean_policy_failures:
        lines.append("")
        lines.append("Clean policy failures:")
        for result in ev.clean_policy_failures:
            lines.append(f"  - {result.name}: {_plain(_clean_notes(result))}")
    if ev.missed:
        lines.append("")
        lines.append("Gaps:")
        for result in ev.missed:
            lines.append("  " + _plain(_gap_line(result).lstrip("- ")))
    if out_path is not None:
        lines.append("")
        try:
            shown = out_path.resolve().relative_to(ROOT).as_posix()
        except ValueError:
            shown = str(out_path)
        lines.append(f"Wrote {shown}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- CLI


def _missing_fixtures(ground_truth: GroundTruth, testdata_dir: Path) -> list[str]:
    missing = []
    for case in ground_truth.cases:
        path = resolve_fixture(testdata_dir, case.file)
        if not path.is_file():
            missing.append(case.file)
    return missing


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out", type=Path, default=DEFAULT_OUT,
        help="Markdown report path (default: docs/eval_results.md)",
    )
    parser.add_argument(
        "--no-write", action="store_true",
        help="print results only; do not write the Markdown report",
    )
    args = parser.parse_args(argv)

    try:
        ground_truth = load_expected(EXPECTED_PATH)
        clean_files = clean_fixture_files(CLEAN_DIR)
        missing = _missing_fixtures(ground_truth, TESTDATA_DIR)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"eval: cannot load fixtures: {exc}", file=sys.stderr)
        return 2
    if missing:
        print(
            "eval: missing risky sample files: " + ", ".join(missing) + "\n"
            "Build them first (from the repo root):\n"
            "  docker run --rm -v \"$PWD\":/repo -w /repo safegate-sandbox:latest "
            "python scripts/build_testdata.py",
            file=sys.stderr,
        )
        return 2

    settings = get_settings()
    runner = DockerRunner(settings)
    file_scans = sum(1 for c in ground_truth.cases if c.input_mode == "file") + len(clean_files)
    print(
        f"eval: scanning {file_scans} file(s) in {settings.SANDBOX_IMAGE}"
        f" ({len(ground_truth.cases)} risky, {len(clean_files)} clean)...",
        file=sys.stderr,
        flush=True,
    )
    try:
        ev = evaluate(
            ground_truth, TESTDATA_DIR, clean_files, sandbox_scanner(settings, runner)
        )
    except SandboxUnavailable as exc:
        print(f"eval: sandbox unavailable: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"eval: could not read fixture: {exc}", file=sys.stderr)
        return 2

    out_path = None if args.no_write else args.out
    if out_path is not None:
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(render_markdown(ev), encoding="utf-8")
        except OSError as exc:
            print(f"eval: could not write {out_path}: {exc}", file=sys.stderr)
            return 2
    print(render_console(ev, out_path))
    return 0 if ev.ok else 1


if __name__ == "__main__":
    sys.exit(main())
