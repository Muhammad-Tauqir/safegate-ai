"""scripts/eval.py: evaluation metrics, report, and scanner adapters (issue #43)."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

from app.config import Settings
from app.findings import lookup
from app.models import Finding
from app.sandbox_runner import RunResult

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import eval as ev  # noqa: E402


def _finding(fid: str, severity: str | None = None) -> dict:
    spec = lookup(fid)
    return {
        "id": fid,
        "category": spec.category,
        "severity": severity or spec.severity,
        "title": spec.title,
        "detail": "test finding",
        "location": "test",
        "snippet": None,
    }


def _model_finding(fid: str, severity: str | None = None) -> Finding:
    spec = lookup(fid)
    return Finding(
        id=fid,
        category=spec.category,
        severity=severity or spec.severity,
        title=spec.title,
        detail="test finding",
    )


def _case(file: str, required: tuple[str, ...], technique: str,
          mode: str = "file") -> ev.RiskyCase:
    return ev.RiskyCase(
        file=file,
        input_mode=mode,
        required=required,
        verdict_not="NO_THREATS_FOUND",
        expected_miss=False,
        technique=technique,
    )


def _case_result(technique: str, caught: bool) -> ev.CaseResult:
    case = _case(f"risky/generated/{technique}.txt", ("TYPE_MISMATCH",), technique)
    if caught:
        obs = ev.Observation(("TYPE_MISMATCH",), "SUSPICIOUS", 30)
        return ev.CaseResult(case, obs, True, ())
    obs = ev.Observation((), "NO_THREATS_FOUND", 0)
    return ev.CaseResult(case, obs, False, ("TYPE_MISMATCH",))


def _clean_result(name: str, flagged: bool) -> ev.CleanResult:
    if flagged:
        obs = ev.Observation(("PROMPT_INJECTION",), "SUSPICIOUS", 30)
    else:
        obs = ev.Observation()
    return ev.judge_clean(name, obs)


# --- ground truth and fixtures ------------------------------------------------


def test_load_expected_committed_ground_truth():
    gt = ev.load_expected()
    assert len(gt.cases) == 15
    assert len({c.technique for c in gt.cases}) == 15
    modes = {c.input_mode for c in gt.cases}
    assert modes == {"file", "message", "link"}
    assert sum(c.input_mode == "file" for c in gt.cases) == 13
    assert gt.accept_stronger["PROMPT_INJECTION"] == ("PROMPT_INJECTION_HIDDEN",)
    by_name = {Path(c.file).name: c for c in gt.cases}
    assert by_name["eicar.txt"].required == ("YARA_MATCH:EICAR_Test_File",)
    assert by_name["urdu_injection.docx"].expected_miss is False
    assert by_name["scam_message.txt"].input_mode == "message"
    assert by_name["lookalike_link.txt"].input_mode == "link"


def test_clean_fixture_files_are_the_committed_clean_set():
    files = ev.clean_fixture_files()
    names = [p.name for p in files]
    assert len(names) == 26
    assert "README.md" not in names
    assert "academic_prompt_injection.docx" in names
    assert names == sorted(names)


@pytest.mark.parametrize("mutate,message", [
    (lambda d: d["risky"][0].update(file="../escape.pdf"), "relative to testdata"),
    (lambda d: d["risky"][0].update(input_mode="other"), "input_mode"),
    (lambda d: d["risky"][0].update(required_findings=["NOT_A_FINDING"]), "unknown finding"),
    (lambda d: d["risky"][0].update(required_findings=[]), "must not be empty"),
    (lambda d: d["accept_stronger"].update({"PROMPT_INJECTION": ["NOPE"]}), "unknown finding"),
])
def test_load_expected_rejects_bad_ground_truth(tmp_path, mutate, message):
    data = json.loads(ev.EXPECTED_PATH.read_text(encoding="utf-8"))
    mutate(data)
    path = tmp_path / "expected.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        ev.load_expected(path)


# --- pass/fail rules ----------------------------------------------------------


def test_risky_pass_requires_every_required_finding_and_a_real_verdict():
    case = _case("risky/generated/x.pdf", ("TYPE_MISMATCH", "EXECUTABLE_CONTENT"), "x")
    ok = ev.judge_risky(case, ev.Observation(
        ("EXECUTABLE_CONTENT", "TYPE_MISMATCH", "YARA_MATCH:Extra"), "HIGH_RISK", 90
    ), {})
    assert ok.caught and ok.missing_required == ()

    missing = ev.judge_risky(case, ev.Observation(("TYPE_MISMATCH",), "SUSPICIOUS", 30), {})
    assert not missing.caught and missing.missing_required == ("EXECUTABLE_CONTENT",)

    no_verdict = ev.judge_risky(case, ev.Observation(
        ("TYPE_MISMATCH", "EXECUTABLE_CONTENT"), "NO_THREATS_FOUND", 0
    ), {})
    assert not no_verdict.caught and no_verdict.missing_required == ()

    errored = ev.judge_risky(case, ev.Observation(
        ("TYPE_MISMATCH", "EXECUTABLE_CONTENT"), "HIGH_RISK", 90, error="gap"
    ), {})
    assert not errored.caught


def test_accept_stronger_meets_the_weaker_required_finding():
    case = _case("risky/generated/comments_injection.docx", ("HIDDEN_COMMENT", "PROMPT_INJECTION"), "x")
    accept = {"PROMPT_INJECTION": ("PROMPT_INJECTION_HIDDEN",)}
    result = ev.judge_risky(case, ev.Observation(
        ("HIDDEN_COMMENT", "PROMPT_INJECTION_HIDDEN"), "SUSPICIOUS", 30
    ), accept)
    assert result.caught and result.missing_required == ()

    still_missing = ev.judge_risky(case, ev.Observation(
        ("PROMPT_INJECTION_HIDDEN",), "SUSPICIOUS", 30
    ), accept)
    assert not still_missing.caught and still_missing.missing_required == ("HIDDEN_COMMENT",)


def test_clean_false_positive_and_academic_exception():
    clean = ev.judge_clean("notes.txt", ev.Observation())
    assert (clean.false_positive, clean.policy_ok, clean.unexpected_fp) == (False, True, False)

    low = ev.judge_clean("notes.txt", ev.Observation(("HIDDEN_COMMENT",), "NO_THREATS_FOUND", 5))
    assert (low.false_positive, low.policy_ok, low.unexpected_fp) == (True, False, True)

    academic_ok = ev.judge_clean(
        "academic_prompt_injection.docx",
        ev.Observation(("PROMPT_INJECTION",), "SUSPICIOUS", 30),
    )
    assert (academic_ok.false_positive, academic_ok.policy_ok, academic_ok.unexpected_fp) == (
        True, True, False,
    )

    academic_high = ev.judge_clean(
        "academic_prompt_injection.docx",
        ev.Observation(("PROMPT_INJECTION_HIDDEN",), "HIGH_RISK", 80),
    )
    assert (academic_high.false_positive, academic_high.policy_ok, academic_high.unexpected_fp) == (
        True, False, True,
    )

    gap = ev.judge_clean("notes.txt", ev.Observation(error="scanner failed"))
    assert (gap.false_positive, gap.policy_ok, gap.unexpected_fp) == (True, False, True)


def test_target_boundaries_are_inclusive_at_90_and_5_percent():
    risky_90 = tuple(_case_result(f"t{i}", i < 9) for i in range(10))  # 9/10 = 90%
    clean_5 = tuple(
        _clean_result("academic_prompt_injection.docx" if i == 0 else f"c{i}.txt", i == 0)
        for i in range(20)
    )  # 1/20 = 5%, documented academic near-miss
    ev_90 = ev.Evaluation(risky_90, clean_5)
    assert ev_90.caught == 9 and ev_90.detection_ok
    assert ev_90.fp_count == 1 and ev_90.unexpected_fp_count == 0
    assert ev_90.fp_ok and ev_90.policy_ok and ev_90.ok

    ev_89 = ev.Evaluation(risky_90[:8] + (_case_result("t8", False), _case_result("t9", False)),
                          clean_5)
    assert not ev_89.detection_ok and not ev_89.ok

    clean_10 = clean_5[:18] + (_clean_result("extra.txt", True), clean_5[19])
    ev_10fp = ev.Evaluation(risky_90, clean_10)
    assert ev_10fp.fp_count == 2 and not ev_10fp.fp_ok and not ev_10fp.ok


def test_evaluate_dispatches_modes_and_builds_report(tmp_path):
    testdata = tmp_path / "testdata"
    (testdata / "risky" / "generated").mkdir(parents=True)
    for name in ("report.pdf", "msg.txt", "link.txt"):
        (testdata / "risky" / "generated" / name).write_bytes(b"x")
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    for name in ("notes.txt", "academic_prompt_injection.docx"):
        (clean_dir / name).write_bytes(b"x")

    gt = ev.GroundTruth(
        accept_stronger={},
        cases=(
            _case("risky/generated/report.pdf", ("TYPE_MISMATCH",), "type_mismatch"),
            _case("risky/generated/msg.txt", ("SCAM_CREDENTIAL_REQUEST",), "scam_message", "message"),
            _case("risky/generated/link.txt", ("LOOKALIKE_DOMAIN",), "lookalike_link", "link"),
        ),
    )
    seen: list[tuple[str, str]] = []
    observations = {
        "report.pdf": ev.Observation(("TYPE_MISMATCH",), "SUSPICIOUS", 30),
        "msg.txt": ev.Observation(error="app.message_analyzer is not implemented yet (#45)"),
        "link.txt": ev.Observation(("LOOKALIKE_DOMAIN",), "SUSPICIOUS", 30),
        "notes.txt": ev.Observation(),
        "academic_prompt_injection.docx": ev.Observation(
            ("PROMPT_INJECTION",), "SUSPICIOUS", 30
        ),
    }

    def scan(path: Path, display_name: str, mode: str) -> ev.Observation:
        seen.append((display_name, mode))
        return observations[display_name]

    result = ev.evaluate(gt, testdata, ev.clean_fixture_files(clean_dir), scan)
    assert seen == [
        ("report.pdf", "file"),
        ("msg.txt", "message"),
        ("link.txt", "link"),
        ("academic_prompt_injection.docx", "file"),
        ("notes.txt", "file"),
    ]
    assert result.caught == 2 and result.risky_total == 3
    assert result.fp_count == 1 and result.clean_total == 2
    assert result.unexpected_fp_count == 0
    assert [r.case.technique for r in result.missed] == ["scam_message"]

    md = ev.render_markdown(result)
    assert "# Evaluation results" in md
    assert "| Detection rate (risky set) | 2/3 (66.7%) | >= 90% | FAIL |" in md
    assert "`scam_message`" in md and "not implemented yet (#45)" in md
    assert "Documented academic near-miss" in md
    assert "| `lookalike_link` |" in md and "| PASS |" in md

    console = ev.render_console(result)
    assert "Per-technique table:" in console
    assert "Detection rate: 2/3 (66.7%)" in console
    assert "MISS" in console and "scam_message" in console
    assert "Gaps:" in console


def test_report_explains_required_findings_with_no_threats_verdict():
    case = _case("risky/generated/pdf_embedded.pdf", ("PDF_EMBEDDED_FILE",), "pdf_embedded_file")
    result = ev.CaseResult(
        case,
        ev.Observation(("PDF_EMBEDDED_FILE",), "NO_THREATS_FOUND", 15),
        False,
        (),
    )
    evaluation = ev.Evaluation((result,), ())
    md = ev.render_markdown(evaluation)
    assert "Required finding(s) present, but score 15 gives verdict NO_THREATS_FOUND" in md
    assert "scoring threshold / ground-truth gap" in md


# --- scanner adapters ---------------------------------------------------------


class FakeRunner:
    def __init__(self, findings: list[dict] | None = None, timeout: bool = False):
        self.findings = findings or []
        self.timeout = timeout
        self.meta: dict | None = None
        self.argv: list[str] | None = None
        self.step: str | None = None
        self.data: bytes | None = None

    def run(self, job_dir: Path, argv: list[str], step: str) -> RunResult:
        job_dir = Path(job_dir)
        self.meta = json.loads((job_dir / "meta.json").read_text(encoding="utf-8"))
        self.data = (job_dir / "input").read_bytes()
        self.argv, self.step = argv, step
        if self.timeout:
            return RunResult(returncode=None, timed_out=True, seconds=0.1)
        evidence = {
            "job_id": self.meta["job_id"],
            "file": {
                "name": self.meta["display_name"],
                "size": len(self.data),
                "sha256": self.meta["sha256"],
                "claimed_ext": self.meta["claimed_ext"],
                "detected_mime": "application/pdf",
                "detected_ext": "pdf",
            },
            "findings": self.findings,
            "checks_run": ["filetype"],
            "errors": [],
        }
        out = job_dir / argv[-1].removeprefix("/job/")
        out.write_text(json.dumps(evidence), encoding="utf-8")
        return RunResult(returncode=0, timed_out=False, seconds=0.1)


def test_sandbox_file_scanner_builds_job_and_scores(tmp_path):
    source = tmp_path / "hidden_white.docx"
    source.write_bytes(b"fixture bytes")
    runner = FakeRunner([_finding("PROMPT_INJECTION_HIDDEN")])
    obs = ev.scan_file_in_sandbox(source, Settings(), runner)
    assert obs.error is None
    assert obs.findings == ("PROMPT_INJECTION_HIDDEN",)
    assert (obs.verdict, obs.score) == ("HIGH_RISK", 80)
    assert runner.meta is not None
    assert len(runner.meta["job_id"]) == 12 and all(c in "0123456789abcdef" for c in runner.meta["job_id"])
    assert runner.meta["original_name"] == "hidden_white.docx"
    assert runner.meta["claimed_ext"] == "docx"
    assert runner.data == b"fixture bytes"
    assert runner.step == "analyze"
    assert runner.argv is not None and runner.argv[-2:] == ["/job/input", "/job/evidence.json"]


def test_sandbox_file_scanner_reports_timeout_as_gap(tmp_path):
    source = tmp_path / "slow.pdf"
    source.write_bytes(b"%PDF-1.4")
    runner = FakeRunner(timeout=True)
    obs = ev.scan_file_in_sandbox(source, Settings(), runner)
    assert "PARSE_ERROR" in obs.findings
    assert obs.error and "took longer" in obs.error
    assert obs.verdict == "SUSPICIOUS"


def test_app_analyzer_adapter_converts_findings_and_reports_gaps(monkeypatch):
    fake = types.SimpleNamespace(analyze_message=lambda text: {"findings": [_model_finding("TYPE_MISMATCH")]})
    monkeypatch.setitem(sys.modules, "app.fake_message_analyzer", fake)
    obs = ev._app_analyzer("app.fake_message_analyzer", ("analyze_message",), "hello", issue="#45")
    assert obs.findings == ("TYPE_MISMATCH",) and obs.verdict == "SUSPICIOUS" and obs.score == 30
    assert obs.error is None

    missing = ev._app_analyzer("app.eval_missing_module", ("analyze",), "x", issue="#45")
    assert missing.findings == () and missing.verdict == "NO_THREATS_FOUND"
    assert missing.error and "not implemented yet (#45)" in missing.error

    def boom(_text):
        raise RuntimeError("boom")

    fake2 = types.SimpleNamespace(analyze_text=boom)
    monkeypatch.setitem(sys.modules, "app.fake_broken_analyzer", fake2)
    broken = ev._app_analyzer("app.fake_broken_analyzer", ("analyze_text",), "x", issue="#45")
    assert broken.error and "failed: RuntimeError" in broken.error


# --- CLI ----------------------------------------------------------------------


def _write_cli_fixtures(tmp_path: Path) -> tuple[Path, Path, Path]:
    testdata = tmp_path / "testdata"
    (testdata / "risky" / "generated").mkdir(parents=True)
    (testdata / "risky" / "generated" / "report.pdf").write_bytes(b"x")
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "notes.txt").write_bytes(b"x")
    expected = {
        "accept_stronger": {},
        "risky": [{
            "file": "risky/generated/report.pdf",
            "input_mode": "file",
            "required_findings": ["TYPE_MISMATCH"],
            "verdict_not": "NO_THREATS_FOUND",
            "expected_miss": False,
            "technique": "type_mismatch",
        }],
    }
    expected_path = tmp_path / "expected.json"
    expected_path.write_text(json.dumps(expected), encoding="utf-8")
    return testdata, clean, expected_path


def test_cli_writes_report_and_returns_zero_when_targets_met(tmp_path, monkeypatch, capsys):
    testdata, clean, expected_path = _write_cli_fixtures(tmp_path)
    monkeypatch.setattr(ev, "TESTDATA_DIR", testdata)
    monkeypatch.setattr(ev, "EXPECTED_PATH", expected_path)
    monkeypatch.setattr(ev, "CLEAN_DIR", clean)
    monkeypatch.setattr(ev, "get_settings", lambda: Settings())
    monkeypatch.setattr(ev, "DockerRunner", lambda settings: object())
    monkeypatch.setattr(ev, "sandbox_scanner", lambda settings, runner: (
        lambda path, name, mode: ev.Observation(("TYPE_MISMATCH",), "SUSPICIOUS", 30)
        if name == "report.pdf" else ev.Observation()
    ))
    out = tmp_path / "out.md"
    rc = ev.main(["--out", str(out)])
    captured = capsys.readouterr()
    assert rc == 0
    assert out.is_file()
    assert "Detection rate: 1/1 (100.0%)" in captured.out
    assert "Per-technique table:" in captured.out
    assert "FP rate:        0/1 (0.0%)" in captured.out
    assert "Overall: PASS" in out.read_text(encoding="utf-8")


def test_cli_missing_risky_file_explains_build_command(tmp_path, monkeypatch, capsys):
    testdata, clean, expected_path = _write_cli_fixtures(tmp_path)
    (testdata / "risky" / "generated" / "report.pdf").unlink()
    monkeypatch.setattr(ev, "TESTDATA_DIR", testdata)
    monkeypatch.setattr(ev, "EXPECTED_PATH", expected_path)
    monkeypatch.setattr(ev, "CLEAN_DIR", clean)
    rc = ev.main(["--no-write"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "missing risky sample files: risky/generated/report.pdf" in captured.err
    assert "scripts/build_testdata.py" in captured.err
