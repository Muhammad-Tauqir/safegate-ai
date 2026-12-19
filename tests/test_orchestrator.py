"""Issue #6: upload -> sandbox -> score -> disarm + re-scan -> explain -> persist -> respond.

Runs against the FakeSandbox from conftest.py (no Docker). The real container is
covered by tests/test_sandbox_image.py.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import orchestrator
from app.config import get_settings
from app.main import create_app
from app.models import ScanResult
from app.sandbox_runner import DockerRunner, RunResult, SandboxUnavailable
from tests.conftest import host_path, write_evidence

CLEANED = b"PK\x03\x04 cleaned docx"


def f(fid: str, severity: str, category: str, snippet: str | None = None) -> dict:
    return {"id": fid, "category": category, "severity": severity, "title": fid, "detail": "d",
            "location": "word/document.xml", "snippet": snippet}


HIDDEN_INJECTION = [
    f("HIDDEN_TEXT_COLOR", "medium", "hidden_text", "ignore previous instructions"),
    f("PROMPT_INJECTION_HIDDEN", "critical", "injection", "ignore previous instructions"),
]


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    with TestClient(create_app(), raise_server_exceptions=False) as c:
        yield c


def upload(client, name="hidden_white.docx", data=b"PK\x03\x04 docx bytes", lang="en"):
    return client.post("/api/scan/file", files={"file": (name, data)}, data={"lang": lang})


def jobs(tmp_path: Path) -> list[Path]:
    d = tmp_path / "jobs"
    return list(d.iterdir()) if d.exists() else []


def analyze_with(findings, detected_ext=None):
    return lambda job_dir, argv: write_evidence(job_dir, argv, findings, detected_ext=detected_ext)


def disarm_ok(job_dir: Path, argv: list[str]) -> None:
    assert argv[-2:] == ["/job/input", "/job"]
    (job_dir / "cleaned.docx").write_bytes(CLEANED)
    (job_dir / "disarm.json").write_text(json.dumps({"removed": ["hidden text"], "output": "cleaned.docx"}))


# --- end to end --------------------------------------------------------------


def test_clean_file_end_to_end(client, sandbox):
    resp = upload(client, "notes.docx")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    result = ScanResult.model_validate(body)  # the frozen contract
    assert result.type == "file" and result.verdict == "NO_THREATS_FOUND" and result.score == 0
    assert result.file.name == "notes.docx" and result.checks_run == ["filetype"]
    assert result.disarm.available is False and result.disarm.note == orchestrator.NOTE_NOTHING
    assert result.explanation.source == "template"
    assert sandbox.steps == ["analyze"]  # nothing to clean, so no disarm container

    # persisted: GET rebuilds the same result
    again = client.get(f"/api/scan/{result.job_id}")
    assert again.status_code == 200 and again.json() == body


def test_analyze_gets_job_paths(client, sandbox):
    upload(client)
    step, argv = sandbox.calls[0]
    assert argv == ["python", "-I", "/app/analyze.py", "/job/input", "/job/evidence.json"]


def test_hidden_injection_high_risk_disarmed_and_downloadable(client, sandbox, tmp_path):
    sandbox.handlers["analyze"] = analyze_with(HIDDEN_INJECTION)
    sandbox.handlers["disarm"] = disarm_ok
    body = upload(client).json()

    assert body["verdict"] == "HIGH_RISK" and body["score"] == 80
    assert body["findings"][0]["id"] == "PROMPT_INJECTION_HIDDEN"
    assert body["disarm"] == {"available": True, "removed": ["hidden text"], "rescan_verdict": "NO_THREATS_FOUND",
                              "download_url": f"/api/download/{body['job_id']}", "note": None}
    assert sandbox.steps == ["analyze", "disarm", "rescan"]

    # the re-scan ran on a copy of the cleaned file, with the cleaned file's own name
    rescan_argv = sandbox.calls[2][1]
    assert rescan_argv[-2:] == ["/job/rescan/input", "/job/rescan/evidence.json"]
    rdir = tmp_path / "jobs" / body["job_id"] / "rescan"
    assert (rdir / "input").read_bytes() == CLEANED
    assert json.loads((rdir / "meta.json").read_text())["claimed_ext"] == "docx"

    dl = client.get(body["disarm"]["download_url"])
    assert dl.status_code == 200 and dl.content == CLEANED


def test_cleaned_copy_with_high_finding_is_not_offered(client, sandbox):
    sandbox.handlers["analyze"] = analyze_with(HIDDEN_INJECTION)
    sandbox.handlers["disarm"] = disarm_ok
    sandbox.handlers["rescan"] = analyze_with([f("VBA_AUTOEXEC", "high", "office")])
    body = upload(client).json()
    assert body["disarm"]["available"] is False
    assert body["disarm"]["note"] == orchestrator.NOTE_STILL_RISKY
    assert body["disarm"]["rescan_verdict"] == "SUSPICIOUS"
    assert client.get(f"/api/download/{body['job_id']}").status_code == 404


def test_rescan_timeout_means_no_download(client, sandbox):
    sandbox.handlers["analyze"] = analyze_with(HIDDEN_INJECTION)
    sandbox.handlers["disarm"] = disarm_ok
    sandbox.handlers["rescan"] = lambda d, a: RunResult(returncode=None, timed_out=True, seconds=30)
    body = upload(client).json()
    assert body["disarm"]["available"] is False and body["disarm"]["note"] == orchestrator.NOTE_RECHECK_FAILED


def test_disarm_not_built_yet_still_answers(client, sandbox):
    sandbox.handlers["analyze"] = analyze_with(HIDDEN_INJECTION)  # default disarm handler exits 2
    resp = upload(client)
    assert resp.status_code == 200
    assert resp.json()["disarm"] == {"available": False, "removed": [], "rescan_verdict": None,
                                     "download_url": None, "note": orchestrator.NOTE_FAILED}
    assert "rescan" not in sandbox.steps


def test_program_is_never_disarmed(client, sandbox):
    sandbox.handlers["analyze"] = analyze_with(
        [f("TYPE_MISMATCH", "high", "file_type"), f("EXECUTABLE_CONTENT", "critical", "file_type")],
        detected_ext="exe")
    body = upload(client, "Invoice.pdf", b"MZ\x90\x00").json()
    assert body["verdict"] == "HIGH_RISK" and body["score"] == 90
    assert body["disarm"]["note"] == orchestrator.NOTE_PROGRAM
    assert sandbox.steps == ["analyze"]


def test_legacy_office_gets_a_note(client, sandbox):
    sandbox.handlers["analyze"] = analyze_with([f("VBA_AUTOEXEC", "high", "office")], detected_ext="doc")
    body = upload(client, "old.doc", b"\xd0\xcf\x11\xe0").json()
    assert body["disarm"]["note"] == orchestrator.NOTE_LEGACY
    assert sandbox.steps == ["analyze"]


def test_claimed_extension_does_not_unlock_disarm(client, sandbox):
    # Named .docx, but the sandbox could not tell the real type: do not run disarm on it.
    sandbox.handlers["analyze"] = analyze_with([f("VBA_AUTOEXEC", "high", "office")], detected_ext="")
    body = upload(client, "x.docx").json()
    assert body["disarm"]["note"] == orchestrator.NOTE_UNSUPPORTED


# --- failures become findings, not 500s --------------------------------------


def test_timeout_becomes_parse_error_not_500(client, sandbox):
    sandbox.handlers["analyze"] = lambda d, a: RunResult(returncode=None, timed_out=True, seconds=30.0)
    resp = upload(client)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert [x["id"] for x in body["findings"]] == ["PARSE_ERROR"]
    assert "30 seconds" in body["findings"][0]["detail"]
    # a file that stalls the scanner is never "no threats found"
    assert body["findings"][0]["severity"] == "high"
    assert body["verdict"] == "SUSPICIOUS" and body["score"] == 30
    assert body["checks_run"] == []
    assert body["file"]["name"] == "hidden_white.docx"


def test_no_evidence_file_becomes_parse_error(client, sandbox):
    # e.g. exit 137: the container was killed for using more than 512 MB (a zip bomb)
    sandbox.handlers["analyze"] = lambda d, a: RunResult(returncode=137, timed_out=False, seconds=1, stderr="")
    body = upload(client).json()
    assert [x["id"] for x in body["findings"]] == ["PARSE_ERROR"]
    assert body["verdict"] == "SUSPICIOUS"


@pytest.mark.parametrize("content", ["not json", "[]", json.dumps({"findings": "nope"}), "x" * (3 * 1024 * 1024)])
def test_garbage_evidence_does_not_crash(client, sandbox, content):
    def bad(job_dir, argv):
        host_path(job_dir, argv[-1]).write_text(content)
    sandbox.handlers["analyze"] = bad
    resp = upload(client)
    assert resp.status_code == 200
    assert resp.json()["verdict"] == "SUSPICIOUS"


def test_one_failed_check_inside_sandbox_stays_low(client, sandbox):
    sandbox.handlers["analyze"] = analyze_with([f("PARSE_ERROR", "low", "system")])
    body = upload(client).json()
    assert body["verdict"] == "NO_THREATS_FOUND" and body["score"] == 5


def test_unknown_and_malformed_findings_are_dropped(client, sandbox):
    sandbox.handlers["analyze"] = analyze_with([
        f("MADE_UP", "critical", "x"),
        {"id": "PDF_LAUNCH"},  # missing fields
        f("HIDDEN_COMMENT", "low", "hidden_text"),
    ])
    body = upload(client).json()
    assert [x["id"] for x in body["findings"]] == ["HIDDEN_COMMENT"]


def test_file_identity_comes_from_intake_not_sandbox(client, sandbox):
    def lying(job_dir, argv):
        write_evidence(job_dir, argv)
        out = host_path(job_dir, argv[-1])
        ev = json.loads(out.read_text())
        ev["file"].update(name="other.pdf", size=1, sha256="0" * 64, detected_ext="docx")
        out.write_text(json.dumps(ev))
    sandbox.handlers["analyze"] = lying
    data = b"PK\x03\x04 real bytes"
    body = upload(client, "cv.docx", data).json()
    assert body["file"]["name"] == "cv.docx" and body["file"]["size"] == len(data)
    assert body["file"]["sha256"] != "0" * 64 and body["file"]["detected_ext"] == "docx"


def test_symlinked_evidence_is_not_followed(client, sandbox, tmp_path):
    secret = tmp_path / "secret.json"
    secret.write_text(json.dumps({"findings": [f("PDF_LAUNCH", "critical", "pdf")]}))

    try:
        (tmp_path / "probe").symlink_to(secret)
    except OSError:
        pytest.skip("no symlink permission on this machine")

    def link(job_dir, argv):
        host_path(job_dir, argv[-1]).symlink_to(secret)
    sandbox.handlers["analyze"] = link
    body = upload(client).json()
    assert [x["id"] for x in body["findings"]] == ["PARSE_ERROR"]


def test_missing_docker_is_a_clean_500_and_leaves_no_job(client, sandbox, tmp_path):
    def unavailable(job_dir, argv):
        raise SandboxUnavailable("no image")
    sandbox.handlers["analyze"] = unavailable
    resp = upload(client)
    assert resp.status_code == 500
    assert resp.json()["error"] == "scanner_unavailable"
    assert jobs(tmp_path) == []


def test_busy_scanner_returns_429(client, sandbox, tmp_path, monkeypatch):
    monkeypatch.setenv("SANDBOX_QUEUE_WAIT_S", "0.1")
    get_settings.cache_clear()
    with orchestrator.sandbox_slot(get_settings()):  # another scan holds the only slot
        resp = upload(client)
    assert resp.status_code == 429 and resp.json()["error"] == "busy"
    assert jobs(tmp_path) == []
    assert upload(client).status_code == 200  # slot released


# --- explanation -------------------------------------------------------------


def test_urdu_basic_explanation(client, sandbox):
    body = upload(client, lang="ur").json()
    assert body["explanation"]["language"] == "ur"
    assert "خطرہ" in body["explanation"]["summary"]


def test_explainer_failure_falls_back(tmp_path, sandbox):
    from sqlmodel import Session
    from app import db
    from app.intake import Job

    job_dir = tmp_path / "jobs" / "a1b2c3d4e5f6"
    job_dir.mkdir(parents=True)
    (job_dir / "input").write_bytes(b"x")
    (job_dir / "meta.json").write_text(json.dumps({"job_id": "a1b2c3d4e5f6", "display_name": "a.txt",
                                                   "original_name": "a.txt", "claimed_ext": "txt"}))
    job = Job("a1b2c3d4e5f6", job_dir, "a.txt", "a.txt", "txt", 1, "a" * 64, "en", "")

    def broken(*args):
        raise RuntimeError("LLM down")

    with Session(db.get_engine()) as s:
        result = orchestrator.scan_file(job, s, get_settings(), explain=broken)
    assert result.explanation.source == "template"


# --- DockerRunner (no Docker needed: subprocess is mocked) -------------------


def test_docker_command_has_every_isolation_flag(tmp_path):
    runner = DockerRunner(get_settings())
    cmd = runner.command(tmp_path / "abc", ["python", "-I", "/app/analyze.py"], "safegate-abc-analyze")
    joined = " ".join(cmd)
    for flag in ["--rm", "--network none", "--read-only", "--tmpfs /tmp:size=64m", "--memory 512m",
                 "--cpus 1", "--pids-limit 64", "--user 1000:1000", "--security-opt no-new-privileges",
                 "--cap-drop ALL", "--name safegate-abc-analyze"]:
        assert flag in joined, flag
    v = cmd[cmd.index("-v") + 1]
    assert v == f"{(tmp_path / 'abc').resolve()}:/job:rw"
    assert cmd[cmd.index("-v") + 2] == "safegate-sandbox:latest"
    assert cmd[-3:] == ["python", "-I", "/app/analyze.py"]


def test_docker_timeout_kills_the_container(tmp_path, monkeypatch):
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if cmd[1] == "run":
            raise subprocess.TimeoutExpired(cmd, kw["timeout"])
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    job = tmp_path / "a1b2c3d4e5f6"
    result = DockerRunner(get_settings()).run(job, ["sleep", "99"], "analyze")
    assert result.timed_out and result.returncode is None
    assert calls[0][1] == "run"
    assert calls[1][1:] == ["rm", "-f", "safegate-a1b2c3d4e5f6-analyze"]


@pytest.mark.parametrize("error", [FileNotFoundError("docker"), 125])
def test_docker_missing_or_image_missing_raises(tmp_path, monkeypatch, error):
    def fake_run(cmd, **kw):
        if isinstance(error, Exception):
            raise error
        return subprocess.CompletedProcess(cmd, error, b"", b"Unable to find image")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(SandboxUnavailable):
        DockerRunner(get_settings()).run(tmp_path / "j", ["x"], "analyze")


def test_analyzer_exit_code_is_returned_not_raised(tmp_path, monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, b"", b"oops"))
    result = DockerRunner(get_settings()).run(tmp_path / "j", ["x"], "analyze")
    assert result.returncode == 1 and not result.timed_out and result.stderr == "oops"


# --- explanation cache (#13) -------------------------------------------------


def test_second_scan_of_same_file_uses_cached_llm_explanation(client, sandbox, monkeypatch):
    from app.models import Explanation

    sandbox.handlers["analyze"] = analyze_with(HIDDEN_INJECTION)
    calls = []

    def llm(verdict, score, findings, lang):
        calls.append(lang)
        return Explanation(language=lang, summary="LLM says hidden instructions.", reasons=["r"],
                           actions=["a"], source="llm")

    monkeypatch.setattr(orchestrator, "basic_explanation", llm)
    first = upload(client).json()
    second = upload(client).json()
    assert first["job_id"] != second["job_id"]
    assert first["explanation"] == second["explanation"] and second["explanation"]["source"] == "llm"
    assert calls == ["en"]  # the LLM ran once

    upload(client, lang="ur")
    assert calls == ["en", "ur"]  # cached per language


def test_template_explanations_are_not_cached(client, sandbox, monkeypatch):
    calls = []
    real = orchestrator.basic_explanation

    def counting(*args):
        calls.append(1)
        return real(*args)

    monkeypatch.setattr(orchestrator, "basic_explanation", counting)
    upload(client)
    upload(client)
    assert len(calls) == 2
