"""OCR step for WhatsApp screenshots (issue #40; PRD F-IN-4)."""

from __future__ import annotations

from pathlib import Path

from app import orchestrator, whatsapp
from app.config import Settings
from app.intake import save_bytes
from app.sandbox_runner import RunResult


def _job(tmp_path):
    settings = Settings(_env_file=None, DATA_DIR=tmp_path, DB_URL=f"sqlite:///{(tmp_path / 'x.db').as_posix()}")
    return settings, save_bytes(b"\x89PNG fake", "screenshot.png", "en", settings)


def test_ocr_runs_the_tesseract_command_in_the_sandbox(tmp_path, sandbox):
    settings, job = _job(tmp_path)

    def fake_ocr(job_dir, argv):
        (Path(job_dir) / "ocr.txt").write_text("  Mubarak ho! BISP lucky draw  ", encoding="utf-8")

    sandbox.handlers["ocr"] = fake_ocr
    assert orchestrator.ocr_image(job, sandbox, settings) == "Mubarak ho! BISP lucky draw"
    assert sandbox.calls == [("ocr", ["python", "-I", "/app/ocr.py", "/job/input", "/job/ocr.txt"])]


def test_ocr_result_is_capped_and_stripped(tmp_path, sandbox):
    settings, job = _job(tmp_path)
    def fake_ocr(job_dir, argv):
        (Path(job_dir) / "ocr.txt").write_text("x" * 9000, encoding="utf-8")

    sandbox.handlers["ocr"] = fake_ocr
    out = orchestrator.ocr_image(job, sandbox, settings)
    assert out == "x" * orchestrator.OCR_TEXT_MAX


def test_ocr_timeout_failure_or_missing_file_returns_none(tmp_path, sandbox):
    settings, job = _job(tmp_path)
    sandbox.handlers["ocr"] = lambda d, a: RunResult(returncode=1, timed_out=False, seconds=0.1, stderr="boom")
    assert orchestrator.ocr_image(job, sandbox, settings) is None
    sandbox.handlers["ocr"] = lambda d, a: RunResult(returncode=None, timed_out=True, seconds=1.0)
    assert orchestrator.ocr_image(job, sandbox, settings) is None
    sandbox.handlers["ocr"] = lambda d, a: None
    assert orchestrator.ocr_image(job, sandbox, settings) is None


def test_ocr_empty_file_is_empty_string_not_failure(tmp_path, sandbox):
    settings, job = _job(tmp_path)
    def fake_ocr(job_dir, argv):
        (Path(job_dir) / "ocr.txt").write_text(" \n \n", encoding="utf-8")

    sandbox.handlers["ocr"] = fake_ocr
    assert orchestrator.ocr_image(job, sandbox, settings) == ""


def test_image_media_detection():
    assert whatsapp.is_image_media("image/jpeg")
    assert whatsapp.is_image_media("image/png; charset=binary")
    assert not whatsapp.is_image_media("application/pdf")
    assert not whatsapp.is_image_media(None)
