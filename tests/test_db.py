"""Persistence (issue #8): a scan survives a restart and GET /api/scan/{id} returns the same result."""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app import db
from app.config import get_settings
from app.main import create_app
from app.models import FindingRow, RedteamRound, RedteamSample, RuleRow, ScanResult, ScanRow

CONTRACTS = Path(__file__).resolve().parent.parent / "docs" / "contracts"
SAMPLES = ["scanresult.file.json", "scanresult.url.json", "scanresult.text.json"]


def sample(name: str) -> ScanResult:
    return ScanResult.model_validate(json.loads((CONTRACTS / name).read_text(encoding="utf-8")))


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    path = tmp_path / "sub" / "safegate.db"  # parent folder does not exist yet
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DB_URL", f"sqlite:///{path.as_posix()}")
    get_settings.cache_clear()
    db.dispose_engines()
    yield path
    db.dispose_engines()
    get_settings.cache_clear()


def session() -> Session:
    return Session(db.get_engine())


@pytest.mark.parametrize("name", SAMPLES)
def test_round_trip_returns_same_result(db_path, name):
    original = sample(name)
    with session() as s:
        db.save_scan(s, original)
    with session() as s:
        loaded = db.load_scan(s, original.job_id)
    assert loaded == original
    # Same instant; read back in UTC because SQLite keeps no offset.
    assert loaded.created_at == original.created_at
    assert loaded.created_at.tzinfo == timezone.utc


def test_scan_survives_restart(db_path):
    original = sample("scanresult.file.json")
    with TestClient(create_app()) as client:
        with session() as s:
            db.save_scan(s, original)
        first = client.get(f"/api/scan/{original.job_id}")
        assert first.status_code == 200, first.text

    # New engine, new app: nothing cached in memory any more.
    assert not db._engines
    assert db_path.exists()
    with TestClient(create_app()) as client:
        again = client.get(f"/api/scan/{original.job_id}")
    assert again.status_code == 200, again.text
    assert again.json() == first.json()
    assert ScanResult.model_validate(again.json()) == original


def test_unknown_job_is_404(db_path):
    with TestClient(create_app(), raise_server_exceptions=False) as client:
        resp = client.get("/api/scan/ffffffffffff")
    assert resp.status_code == 404
    assert resp.json()["error"] == "not_found"


def test_saving_again_replaces_rows(db_path):
    original = sample("scanresult.file.json")
    updated = original.model_copy(update={"score": 95, "findings": original.findings[:1]})
    with session() as s:
        db.save_scan(s, original)
        db.save_scan(s, updated)
    with session() as s:
        assert len(s.exec(select(ScanRow)).all()) == 1
        assert len(s.exec(select(FindingRow)).all()) == 1
        assert db.load_scan(s, original.job_id) == updated


def test_scan_columns_from_spec_are_filled(db_path):
    original = sample("scanresult.file.json")
    with session() as s:
        db.save_scan(s, original)
        row = s.exec(select(ScanRow)).one()
        assert (row.type, row.verdict, row.score, row.language) == ("file", "HIGH_RISK", 80, "en")
        assert row.sha256 == original.file.sha256
        assert row.file_name == "hidden_white.docx"
        ids = [f.finding_id for f in s.exec(select(FindingRow).order_by(FindingRow.id))]
        assert ids == [f.id for f in original.findings]


def test_rule_and_redteam_tables(db_path):
    with session() as s:
        rule = RuleRow(name="hidden_white_text", kind="yara", body="rule x { condition: true }", source="learned")
        rnd = RedteamRound(samples=10, caught=8, missed=2, fp_rate=0.0, detection_rate=0.8, rules_added=1)
        s.add_all([rule, rnd])
        s.commit()
        s.add(RedteamSample(round_id=rnd.id, technique="white_text", file_name="cv.docx", caught=True,
                            finding_ids=["HIDDEN_TEXT_COLOR", "PROMPT_INJECTION_HIDDEN"]))
        s.commit()

    db.dispose_engines()
    with session() as s:
        rule = s.exec(select(RuleRow)).one()
        assert (rule.status, rule.fp_count) == ("active", 0)
        assert rule.created_at.tzinfo == timezone.utc
        rnd = s.exec(select(RedteamRound)).one()
        assert rnd.detection_rate == 0.8
        smp = s.exec(select(RedteamSample)).one()
        assert smp.round_id == rnd.id
        assert smp.finding_ids == ["HIDDEN_TEXT_COLOR", "PROMPT_INJECTION_HIDDEN"]


def test_naive_datetime_is_read_as_utc(db_path):
    original = sample("scanresult.text.json").model_copy(update={"created_at": datetime(2026, 12, 19, 7, 30)})
    with session() as s:
        db.save_scan(s, original)
        assert db.load_scan(s, original.job_id).created_at == datetime(2026, 12, 19, 7, 30, tzinfo=timezone.utc)
