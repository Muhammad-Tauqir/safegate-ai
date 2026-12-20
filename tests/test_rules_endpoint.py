"""GET /api/rules and the URL scan rate limit (issue #58; specs.md 7, 8.15)."""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app import db
from app.config import get_settings
from app.main import create_app
from app.models import ScanResult
from app.redteam import rule_store

ROOT = Path(__file__).resolve().parent.parent
TOKEN = "test-admin-token-123456"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ADMIN_TOKEN", TOKEN)
    get_settings.cache_clear()
    with TestClient(create_app(), raise_server_exceptions=False) as c:
        yield c
    db.dispose_engines()
    get_settings.cache_clear()


def test_rules_requires_admin_token(client):
    for headers in ({}, {"X-Admin-Token": "wrong"}):
        r = client.get("/api/rules", headers=headers)
        assert r.status_code == 401
        assert r.json() == {"error": "unauthorized", "message": "A valid admin token is required."}


def test_rules_lists_base_and_learned_rules(client):
    with Session(db.get_engine()) as s:
        rule_store.record_rule(s, "Learned_Heuristic", "regex", "hidden phrase", "active", fp_count=0)
        rule_store.record_rule(s, "Pending_Rule", "yara", 'rule Pending_Rule { condition: true }', "pending")

    r = client.get("/api/rules", headers={"X-Admin-Token": TOKEN})
    assert r.status_code == 200
    rules = r.json()
    base = [x for x in rules if x["source"] == "base"]
    learned = [x for x in rules if x["source"] == "learned"]

    assert {x["name"] for x in base} == {
        "EICAR_Test_File", "AI_Prompt_Injection_Phrases", "Office_AutoOpen_Macro", "PDF_JavaScript_Marker",
    }
    assert all(x["kind"] == "yara" and x["status"] == "active" and x["id"] is None
               and x["fp_count"] == 0 and x["created_at"] is None and x["body"] for x in base)
    assert [x["name"] for x in learned] == ["Learned_Heuristic", "Pending_Rule"]
    heuristic, pending = learned
    assert heuristic["id"] is not None and heuristic["kind"] == "heuristic"
    assert heuristic["status"] == "active" and heuristic["body"] == "hidden phrase"
    assert pending["kind"] == "yara" and pending["status"] == "pending"
    assert datetime.fromisoformat(pending["created_at"])


def test_base_rules_dir_can_be_missing_or_custom(client, tmp_path, monkeypatch):
    rules_dir = tmp_path / "base"
    rules_dir.mkdir()
    (rules_dir / "custom.yar").write_text(
        'rule First_Rule { strings: $a = "ABCDEF" condition: $a }\n'
        'private rule Second_Rule { condition: true }\n', encoding="utf-8")
    (rules_dir / "notes.txt").write_text("rule Not_A_Yar_File { condition: true }", encoding="utf-8")
    monkeypatch.setenv("BASE_RULES_DIR", str(rules_dir))
    get_settings.cache_clear()
    with TestClient(create_app()) as custom_client:
        rules = custom_client.get("/api/rules", headers={"X-Admin-Token": TOKEN}).json()
        assert [(x["name"], x["kind"], x["source"]) for x in rules] == [
            ("First_Rule", "yara", "base"),
            ("Second_Rule", "yara", "base"),
        ]
    monkeypatch.setenv("BASE_RULES_DIR", str(tmp_path / "missing"))
    get_settings.cache_clear()
    assert client.get("/api/rules", headers={"X-Admin-Token": TOKEN}).json() == []


def test_scan_url_counts_toward_the_rate_limit(client, monkeypatch):
    sample = json.loads((ROOT / "docs" / "contracts" / "scanresult.url.json").read_text(encoding="utf-8"))
    result = ScanResult.model_validate(sample)

    def fake_scan_url(url, lang, session, settings, **kwargs):
        return result

    monkeypatch.setattr("app.orchestrator.scan_url", fake_scan_url)
    for i in range(10):
        r = client.post("/api/scan/url", json={"url": "https://example.com", "lang": "en"})
        assert r.status_code == 200, f"scan {i + 1}"
    r = client.post("/api/scan/url", json={"url": "https://example.com", "lang": "en"})
    assert r.status_code == 429
    assert r.json()["error"] == "rate_limited"
    assert "Retry-After" in r.headers
