"""Cleanup job (issue #10): job folders older than JOB_TTL_MINUTES go; the DB keeps hash + findings, not names."""

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app import db
from app.config import get_settings
from app.main import create_app
from app.models import ScanResult, ScanRow
from scripts.cleanup import REMOVED_NAME, cleanup, forget_names, job_created_at, main

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DB_URL", f"sqlite:///{(tmp_path / 'safegate.db').as_posix()}")
    monkeypatch.setenv("JOB_TTL_MINUTES", "60")
    get_settings.cache_clear()
    db.dispose_engines()
    yield tmp_path
    db.dispose_engines()
    get_settings.cache_clear()


def make_job(jobs: Path, job_id: str, age_min: float | None, meta: bool = True) -> Path:
    """A job folder like intake + sandbox leave behind, created age_min minutes before NOW."""
    d = jobs / job_id
    d.mkdir(parents=True)
    (d / "input").write_bytes(b"%PDF-1.4 x")
    (d / "cleaned.pdf").write_bytes(b"%PDF-1.4 clean")
    if meta and age_min is not None:
        created = (NOW - timedelta(minutes=age_min)).isoformat(timespec="seconds")
        (d / "meta.json").write_text(json.dumps({"job_id": job_id, "created_at": created}), encoding="utf-8")
    return d


def contract_result(kind: str, job_id: str, created_at: datetime) -> ScanResult:
    sample = json.loads((ROOT / "docs" / "contracts" / f"scanresult.{kind}.json").read_text(encoding="utf-8"))
    sample["job_id"] = job_id
    sample["created_at"] = created_at.isoformat()
    return ScanResult.model_validate(sample)


def save_result(result: ScanResult) -> None:
    with Session(db.get_engine()) as s:
        db.save_scan(s, result)


def job_folder(data_dir: Path, result: ScanResult, created_at: datetime) -> Path:
    job = data_dir / "jobs" / result.job_id
    job.mkdir(parents=True)
    (job / "input").write_bytes(b"secret bytes")
    (job / "meta.json").write_text(json.dumps({"created_at": created_at.isoformat()}), encoding="utf-8")
    return job


def test_deletes_only_expired_jobs(tmp_path):
    jobs = tmp_path / "jobs"
    old = make_job(jobs, "aaaaaaaaaaaa", 61)
    edge = make_job(jobs, "bbbbbbbbbbbb", 60)  # exactly the TTL: expired
    fresh = make_job(jobs, "cccccccccccc", 59)

    report = cleanup(jobs, 60, now=NOW)

    assert not old.exists() and not edge.exists()
    assert fresh.exists() and (fresh / "input").exists()
    assert sorted(report.deleted) == ["aaaaaaaaaaaa", "bbbbbbbbbbbb"]
    assert report.kept == 1 and report.failed == []


def test_dry_run_deletes_nothing(tmp_path):
    jobs = tmp_path / "jobs"
    old = make_job(jobs, "aaaaaaaaaaaa", 120)
    report = cleanup(jobs, 60, now=NOW, dry_run=True)
    assert old.exists()
    assert report.deleted == ["aaaaaaaaaaaa"]


def test_leaves_non_job_entries_alone(tmp_path):
    jobs = tmp_path / "jobs"
    jobs.mkdir()
    (jobs / "notes").mkdir()  # not a job id
    (jobs / "README.txt").write_text("x")
    (jobs / "ABCDEFABCDEF").mkdir()  # upper case: new_job_id() never makes these
    for p in jobs.iterdir():
        os.utime(p, (0, 0))  # ancient

    report = cleanup(jobs, 60, now=NOW)

    assert sorted(p.name for p in jobs.iterdir()) == ["ABCDEFABCDEF", "README.txt", "notes"]
    assert report.deleted == [] and len(report.skipped) == 3


def test_symlinked_job_folder_is_not_followed(tmp_path):
    jobs = tmp_path / "jobs"
    jobs.mkdir()
    outside = make_job(tmp_path / "elsewhere", "aaaaaaaaaaaa", 600)
    try:
        (jobs / "aaaaaaaaaaaa").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks need extra rights on this OS")

    cleanup(jobs, 60, now=NOW)

    assert (outside / "input").exists()


def test_falls_back_to_mtime_without_meta(tmp_path):
    jobs = tmp_path / "jobs"
    old = make_job(jobs, "aaaaaaaaaaaa", None, meta=False)
    fresh = make_job(jobs, "bbbbbbbbbbbb", None, meta=False)
    (fresh / "meta.json").write_text("{not json", encoding="utf-8")  # unreadable meta: mtime too
    old_ts = (NOW - timedelta(minutes=90)).timestamp()
    os.utime(old, (old_ts, old_ts))
    new_ts = (NOW - timedelta(minutes=5)).timestamp()
    os.utime(fresh, (new_ts, new_ts))

    assert job_created_at(old) == NOW - timedelta(minutes=90)
    cleanup(jobs, 60, now=NOW)
    assert not old.exists() and fresh.exists()


def test_meta_time_wins_over_mtime(tmp_path):
    """The sandbox writes into the folder later, which bumps its mtime; meta.json still counts."""
    jobs = tmp_path / "jobs"
    d = make_job(jobs, "aaaaaaaaaaaa", 90)
    now_ts = NOW.timestamp()
    os.utime(d, (now_ts, now_ts))
    cleanup(jobs, 60, now=NOW)
    assert not d.exists()


def test_missing_jobs_dir_is_fine(tmp_path):
    report = cleanup(tmp_path / "nope", 60, now=NOW)
    assert report.deleted == [] and report.kept == 0


def test_expired_job_disappears_but_db_keeps_hash_and_findings(data_dir):
    """Done-when of issue #10: folder gone, DB keeps hash + findings, not the file name."""
    old = datetime.now(timezone.utc) - timedelta(minutes=61)
    result = contract_result("file", "abcdef012345", old)
    save_result(result)
    job = job_folder(data_dir, result, old)

    assert main([]) == 0

    assert not job.exists()
    with Session(db.get_engine()) as s:
        kept = db.load_scan(s, result.job_id)
        row = s.exec(select(ScanRow).where(ScanRow.job_id == result.job_id)).first()
    assert kept is not None
    assert kept.file.sha256 == result.file.sha256
    assert kept.findings == result.findings
    assert kept.file.name == REMOVED_NAME
    assert row.file_name is None
    resp = TestClient(create_app()).get(f"/api/scan/{result.job_id}")
    body = resp.json()
    assert resp.status_code == 200 and body["file"]["sha256"] == result.file.sha256
    assert body["file"]["name"] == REMOVED_NAME and "hidden_white.docx" not in resp.text


def test_recent_file_scan_keeps_its_name(data_dir):
    now = datetime.now(timezone.utc)
    result = contract_result("file", "abcdef012345", now)
    save_result(result)
    job = job_folder(data_dir, result, now)

    assert main([]) == 0

    assert job.exists()
    with Session(db.get_engine()) as s:
        kept = db.load_scan(s, result.job_id)
    assert kept.file.name == "hidden_white.docx"


def test_dry_run_keeps_names(data_dir, capsys):
    old = datetime.now(timezone.utc) - timedelta(minutes=61)
    result = contract_result("file", "abcdef012345", old)
    save_result(result)
    job = job_folder(data_dir, result, old)

    assert main(["--dry-run"]) == 0

    out = capsys.readouterr().out
    assert "would delete 1" in out and "names removed 1" in out
    assert job.exists()
    with Session(db.get_engine()) as s:
        kept = db.load_scan(s, result.job_id)
    assert kept.file.name == "hidden_white.docx"


def test_slow_scan_loses_its_name_in_the_same_run_as_its_folder(data_dir):
    """The folder is aged from intake, the row from when the scan finished: still one run."""
    now = datetime.now(timezone.utc)
    old = now - timedelta(minutes=61)
    result = contract_result("file", "abcdef012345", now)
    save_result(result)
    job = job_folder(data_dir, result, old)

    assert main([]) == 0

    assert not job.exists()
    with Session(db.get_engine()) as s:
        kept = db.load_scan(s, result.job_id)
    assert kept.file.name == REMOVED_NAME


def test_old_scan_whose_folder_is_already_gone_loses_its_name(data_dir):
    old = datetime.now(timezone.utc) - timedelta(minutes=61)
    result = contract_result("file", "abcdef012345", old)
    save_result(result)

    assert main([]) == 0

    with Session(db.get_engine()) as s:
        kept = db.load_scan(s, result.job_id)
    assert kept.file.name == REMOVED_NAME


def test_failed_folder_delete_keeps_the_name(data_dir, monkeypatch):
    old = datetime.now(timezone.utc) - timedelta(minutes=61)
    result = contract_result("file", "abcdef012345", old)
    save_result(result)
    job = job_folder(data_dir, result, old)

    def refuse(*args, **kwargs):
        raise OSError("busy")

    monkeypatch.setattr("scripts.cleanup.shutil.rmtree", refuse)

    assert main([]) == 1

    assert job.exists()
    with Session(db.get_engine()) as s:
        kept = db.load_scan(s, result.job_id)
    assert kept.file.name == "hidden_white.docx"


def test_forget_names_is_idempotent_and_leaves_other_scan_types_alone(data_dir):
    old = datetime.now(timezone.utc) - timedelta(minutes=61)
    now = datetime.now(timezone.utc)
    file_result = contract_result("file", "abcdef012345", old)
    url_result = contract_result("url", "0f1e2d3c4b5a", old)
    text_result = contract_result("text", "9a8b7c6d5e4f", old)
    with Session(db.get_engine()) as s:
        for r in (file_result, url_result, text_result):
            db.save_scan(s, r)
        assert forget_names(s, data_dir / "jobs", 60, now=now) == 1
        assert forget_names(s, data_dir / "jobs", 60, now=now) == 0
        file_kept = db.load_scan(s, file_result.job_id)
        url_kept = db.load_scan(s, url_result.job_id)
        text_kept = db.load_scan(s, text_result.job_id)
    assert file_kept.file.name == REMOVED_NAME
    assert url_kept.url == url_result.url
    assert text_kept.text == text_result.text


def test_runs_as_a_script_from_repo_root(data_dir):
    """The cron line runs `python scripts/cleanup.py`, not `python -m`."""
    make_job(data_dir / "jobs", "aaaaaaaaaaaa", 60 * 24 * 365 * 10)  # meta says ten years old
    env = {**os.environ, "DATA_DIR": str(data_dir), "JOB_TTL_MINUTES": "60"}
    out = subprocess.run(
        [sys.executable, "scripts/cleanup.py"], cwd=ROOT, env=env, capture_output=True, text=True, timeout=60
    )
    assert out.returncode == 0, out.stderr
    assert "deleted 1" in out.stdout
    assert not (data_dir / "jobs" / "aaaaaaaaaaaa").exists()
