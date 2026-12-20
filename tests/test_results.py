"""Issue #9: GET /api/scan/{id}, GET /api/download/{id}, GET /api/scans/recent."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app import db
from app.config import get_settings
from app.main import create_app
from app.models import ScanResult

CONTRACTS = Path(__file__).resolve().parent.parent / "docs" / "contracts"
CLEANED = b"PK\x03\x04 cleaned docx bytes"


def sample(name: str, **update) -> ScanResult:
    result = ScanResult.model_validate(json.loads((CONTRACTS / name).read_text(encoding="utf-8")))
    return result.model_copy(update={"created_at": datetime.now(timezone.utc), **update})


@pytest.fixture
def ctx(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DB_URL", f"sqlite:///{(tmp_path / 'safegate.db').as_posix()}")
    monkeypatch.setenv("JOB_TTL_MINUTES", "60")
    get_settings.cache_clear()
    db.dispose_engines()
    with TestClient(create_app(), raise_server_exceptions=False) as client:
        yield client, tmp_path / "jobs"
    db.dispose_engines()
    get_settings.cache_clear()


def save(result: ScanResult) -> None:
    with Session(db.get_engine()) as s:
        db.save_scan(s, result)


def job_with_cleaned_file(jobs: Path, job_id: str, output: str = "cleaned.docx") -> Path:
    job = jobs / job_id
    job.mkdir(parents=True)
    (job / "input").write_bytes(b"original, possibly malicious")
    (job / "cleaned.docx").write_bytes(CLEANED)
    (job / "disarm.json").write_text(json.dumps({"removed": ["hidden text"], "output": output}))
    return job


def assert_404(resp):
    assert resp.status_code == 404, resp.text
    assert resp.json()["error"] == "not_found"


# --- download ------------------------------------------------------------------


def test_download_returns_cleaned_file(ctx):
    client, jobs = ctx
    result = sample("scanresult.file.json")
    save(result)
    job_with_cleaned_file(jobs, result.job_id)

    resp = client.get(result.disarm.download_url)
    assert resp.status_code == 200, resp.text
    assert resp.content == CLEANED
    assert resp.headers["content-type"].startswith("application/vnd.openxmlformats-officedocument")
    assert resp.headers["content-disposition"].startswith("attachment;")
    assert 'filename="hidden_white.cleaned.docx"' in resp.headers["content-disposition"]
    assert resp.headers["cache-control"] == "no-store"


def test_download_finds_cleaned_file_without_disarm_json(ctx):
    client, jobs = ctx
    result = sample("scanresult.file.json")
    save(result)
    (job_with_cleaned_file(jobs, result.job_id) / "disarm.json").unlink()
    assert client.get(f"/api/download/{result.job_id}").content == CLEANED


def test_download_is_404_after_ttl(ctx):
    client, jobs = ctx
    result = sample("scanresult.file.json", created_at=datetime.now(timezone.utc) - timedelta(minutes=61))
    save(result)
    job_with_cleaned_file(jobs, result.job_id)  # files still on disk: cleanup (#10) has not run
    assert_404(client.get(f"/api/download/{result.job_id}"))


def test_download_returns_flattened_pdf_when_requested(ctx):
    client, jobs = ctx
    result = sample("scanresult.file.json")
    save(result)
    job = job_with_cleaned_file(jobs, result.job_id)
    (job / "flattened.pdf").write_bytes(b"%PDF-1.4 image-only flattened")

    resp = client.get(f"/api/download/{result.job_id}?flatten=1")
    assert resp.status_code == 200, resp.text
    assert resp.content == b"%PDF-1.4 image-only flattened"
    assert resp.headers["content-type"] == "application/pdf"
    assert 'filename="hidden_white.flattened.pdf"' in resp.headers["content-disposition"]
    assert resp.headers["cache-control"] == "no-store"

    # Default download still serves the normal cleaned copy.
    assert client.get(f"/api/download/{result.job_id}").content == CLEANED
    assert_404(client.get("/api/download/ffffffffffff?flatten=1"))


def test_flattened_download_is_404_when_not_generated_or_after_ttl(ctx):
    client, jobs = ctx
    result = sample("scanresult.file.json")
    save(result)
    job_with_cleaned_file(jobs, result.job_id)
    assert_404(client.get(f"/api/download/{result.job_id}?flatten=1"))
    (jobs / result.job_id / "flattened.pdf").write_bytes(b"%PDF-1.4 flat")
    assert client.get(f"/api/download/{result.job_id}?flatten=1").status_code == 200
    old = result.model_copy(update={"created_at": datetime.now(timezone.utc) - timedelta(minutes=61)})
    save(old)
    assert_404(client.get(f"/api/download/{result.job_id}?flatten=1"))


def test_download_is_404_when_files_are_gone(ctx):
    client, _ = ctx
    result = sample("scanresult.file.json")
    save(result)
    assert_404(client.get(f"/api/download/{result.job_id}"))


def test_download_is_404_when_disarm_not_available(ctx):
    client, jobs = ctx
    base = sample("scanresult.file.json")
    result = base.model_copy(update={"disarm": base.disarm.model_copy(
        update={"available": False, "download_url": None, "note": "Re-scan still found risks"})})
    save(result)
    job_with_cleaned_file(jobs, result.job_id)  # sandbox wrote it, but the re-scan failed
    assert_404(client.get(f"/api/download/{result.job_id}"))


def test_download_is_404_for_url_and_text_scans(ctx):
    client, jobs = ctx
    for name in ("scanresult.url.json", "scanresult.text.json"):
        result = sample(name)
        save(result)
        job_with_cleaned_file(jobs, result.job_id)
        assert_404(client.get(f"/api/download/{result.job_id}"))


def test_download_unknown_job_is_404(ctx):
    client, _ = ctx
    assert_404(client.get("/api/download/ffffffffffff"))


@pytest.mark.parametrize("bad", ["..%2F..%2Fsafegate.db", "A1B2C3D4E5F6", "a1b2c3d4e5f", "a1b2c3d4e5f6a", "input"])
def test_download_rejects_malformed_job_ids(ctx, bad):
    client, _ = ctx
    assert_404(client.get(f"/api/download/{bad}"))


@pytest.mark.parametrize("output", ["../input", "input", "/etc/passwd", "cleaned.docx/../../input", 42])
def test_download_never_serves_a_name_outside_the_cleaned_file(ctx, output):
    client, jobs = ctx
    result = sample("scanresult.file.json")
    save(result)
    job = job_with_cleaned_file(jobs, result.job_id, output=output)
    (job / "cleaned.docx").unlink()  # nothing legitimate to fall back to
    assert_404(client.get(f"/api/download/{result.job_id}"))


# --- scan result -----------------------------------------------------------------


def test_get_scan_returns_result(ctx):
    client, _ = ctx
    result = sample("scanresult.file.json")
    save(result)
    resp = client.get(f"/api/scan/{result.job_id}")
    assert resp.status_code == 200, resp.text
    assert ScanResult.model_validate(resp.json()) == result


def test_get_scan_malformed_id_is_404(ctx):
    client, _ = ctx
    assert_404(client.get("/api/scan/not-a-job"))


# --- recent ----------------------------------------------------------------------


def test_recent_is_newest_first_and_capped_at_20(ctx):
    client, _ = ctx
    base = sample("scanresult.file.json")
    now = datetime.now(timezone.utc)
    for i in range(25):
        save(base.model_copy(update={"job_id": f"{i:012x}", "score": i, "created_at": now - timedelta(minutes=25 - i)}))

    resp = client.get("/api/scans/recent")
    assert resp.status_code == 200, resp.text
    rows = resp.json()
    assert len(rows) == 20
    assert [r["score"] for r in rows] == list(range(24, 4, -1))
    assert rows[0]["findings"] == len(base.findings)


def test_recent_leaks_nothing_that_identifies_a_file(ctx):
    client, _ = ctx
    results = [sample(n) for n in ("scanresult.file.json", "scanresult.url.json", "scanresult.text.json")]
    for r in results:
        save(r)

    resp = client.get("/api/scans/recent")
    rows = resp.json()
    assert len(rows) == 3
    for row in rows:
        assert set(row) == {"type", "verdict", "score", "language", "findings", "created_at"}

    body = resp.text
    for r in results:
        assert r.job_id not in body
    file_scan = results[0]
    assert file_scan.file.name not in body
    assert file_scan.file.sha256 not in body
    assert "/api/download" not in body
    assert results[1].url.input not in body


def test_recent_scan_without_findings(ctx):
    client, _ = ctx
    save(sample("scanresult.text.json", findings=[], job_id="0123456789ab"))
    assert client.get("/api/scans/recent").json()[0]["findings"] == 0


def test_recent_empty(ctx):
    client, _ = ctx
    resp = client.get("/api/scans/recent")
    assert resp.status_code == 200
    assert resp.json() == []
