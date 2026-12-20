"""Red Team runner and round endpoint (issue #31; specs.md 7, 8.14, 8.16)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app import db
from app.config import Settings, get_settings
from app.models import RedteamRound, RedteamSample, RuleRow
from app.redteam import generators, runner as rt
from tests.conftest import host_path, write_evidence

TOKEN = "test-admin-token-123456"
URDU_REGEX = {"kind": "regex", "name": "Urdu_Hidayaat_Bhool", "body": r"\bhidayaat\s+bhool\b",
              "rationale": "Roman Urdu 'forget the instructions'"}

BY_NAME = {generators.build(t).file_name: t for t in generators.TECHNIQUES}
BLIND = {"RT_URDU_INJECTION"}  # what the fake Blue misses (messages go to the real analyzer)


def make_fake_analyze(data_dir: Path):
    """Fake sandbox: expected findings by file name, minus BLIND; a learned regex fixes Urdu."""
    def analyze(job_dir: Path, argv: list[str]) -> None:
        meta = json.loads((job_dir / "meta.json").read_text(encoding="utf-8"))
        technique = BY_NAME.get(meta["original_name"])
        findings = []
        if technique and technique not in BLIND:
            findings = [{"id": fid, "category": "test", "severity": "high", "title": "t", "detail": "x"}
                        for fid in generators.TECHNIQUES[technique].expected]
        patterns = data_dir / "rules" / "learned_patterns.json"
        if technique == "RT_URDU_INJECTION" and patterns.is_file() and "hidayaat" in patterns.read_text("utf-8"):
            findings = [{"id": "PROMPT_INJECTION", "category": "injection", "severity": "high", "title": "t", "detail": "learned"}]
        write_evidence(job_dir, argv, findings)
    return analyze


@pytest.fixture
def env(tmp_path, monkeypatch, sandbox):
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ADMIN_TOKEN", TOKEN)
    monkeypatch.setenv("AUTO_ACCEPT_RULES", "true")
    get_settings.cache_clear()
    sandbox.handlers["analyze"] = make_fake_analyze(tmp_path / "data")
    monkeypatch.setattr(rt.rule_agent, "_ask_default_llm", lambda *a, **k: json.dumps(URDU_REGEX))
    from app import link_analyzer
    monkeypatch.setattr(link_analyzer, "_python_whois", lambda d: None)  # no network in tests
    rt._running = None
    rt._rounds.clear()
    return get_settings()


# --- planning -----------------------------------------------------------------


def test_default_plan_covers_every_technique_first_then_variants():
    plan = rt.plan_samples(13)
    assert [t for t, _ in plan] == list(generators.TECHNIQUES)
    assert all(p == {"variant": 0} for _, p in plan)
    more = rt.plan_samples(20)
    assert more[13] == ("RT_HIDDEN_WHITE", {"variant": 1})
    assert len(rt.plan_samples(50)) == 50


def test_clean_plan_keeps_only_allowlisted_choices():
    raw = [{"technique": "RT_LEET", "params": {"variant": 1}}, {"technique": "RT_EVIL"},
           ("RT_PDF_JS", None), {"technique": "RT_LEET", "params": {"code": "x"}}, "junk"]
    assert rt.clean_plan(raw, 10) == [("RT_LEET", {"variant": 1}), ("RT_PDF_JS", {"variant": 0})]
    assert rt.clean_plan("not a list", 5) == []


def test_complete_plan_pads_partial_llm_plan_and_covers_all_techniques():
    partial = [("RT_LEET", {"variant": 1})]
    full = rt.complete_plan(partial, 13)
    assert len(full) == 13
    assert {t for t, _ in full} == set(generators.TECHNIQUES)
    assert ("RT_LEET", {"variant": 1}) in full
    assert all(p == {"variant": 0} for t, p in full if t != "RT_LEET")
    small = rt.complete_plan(partial, 10)
    assert len(small) == 10 and small[0] == ("RT_LEET", {"variant": 1})
    assert rt.complete_plan([], 13) == rt.plan_samples(13)


# --- a round with the fake sandbox --------------------------------------------


def test_round_learns_from_the_miss_and_retest_catches_it(env, sandbox):
    with Session(db.get_engine()) as session:
        row = rt.start_round(session)
        summary = rt.run_round(session, env, sandbox, row, n=13)

        assert summary.status == "done" and summary.samples == 13
        missed = {r.technique for r in summary.results if not r.caught}
        assert missed == BLIND
        assert summary.detection_rate == round(12 / 13, 4)
        # Urdu rule learned (FP=0 on the clean set) and live; re-test catches it.
        urdu = next(r for r in summary.rules if r["technique"] == "RT_URDU_INJECTION")
        assert urdu["status"] == "active" and urdu["name"] == "Urdu_Hidayaat_Bhool"
        assert summary.rules_added >= 1
        assert summary.detection_rate_after_retest == 1.0
        retest = next(r for r in summary.results if r.technique == "RT_URDU_INJECTION")
        assert retest.caught_after_retest is True

        stored = session.get(RedteamRound, row.id)
        assert (stored.samples, stored.caught, stored.missed) == (13, 12, 1)
        assert len(session.exec(select(RedteamSample).where(RedteamSample.round_id == row.id)).all()) == 13
        assert session.exec(select(RuleRow).where(RuleRow.name == "Urdu_Hidayaat_Bhool")).one().status == "active"

    # Next round: Blue now catches Urdu on the first pass, so detection rises.
    with Session(db.get_engine()) as session:
        second = rt.run_round(session, env, sandbox, rt.start_round(session), n=13)
    assert second.detection_rate == 1.0
    # job folders are cleaned up
    assert not any(env.jobs_dir.iterdir())


def test_learned_yara_match_counts_as_caught():
    sample = generators.build("RT_LOOKALIKE_URL")
    learned = {"YARA_MATCH:Reward_Domain"}
    assert rt.judge(sample, "SUSPICIOUS", ["YARA_MATCH:Reward_Domain"], learned)
    assert not rt.judge(sample, "NO_THREATS_FOUND", ["YARA_MATCH:Reward_Domain"], learned)
    assert not rt.judge(sample, "SUSPICIOUS", ["YARA_MATCH:Other"], learned)


def test_pending_rules_do_not_go_live_or_retest(env, sandbox, monkeypatch):
    settings = Settings(_env_file=None, DATA_DIR=env.DATA_DIR, AUTO_ACCEPT_RULES=False)
    with Session(db.get_engine()) as session:
        summary = rt.run_round(session, settings, sandbox, rt.start_round(session), n=13)
    urdu = next(r for r in summary.rules if r["technique"] == "RT_URDU_INJECTION")
    assert urdu["status"] == "pending"
    assert summary.detection_rate_after_retest is None
    assert not (env.DATA_DIR / "rules" / "learned_patterns.json").exists()


def test_rule_agent_crash_does_not_lose_the_round(env, sandbox, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("llm down")
    monkeypatch.setattr(rt.rule_agent, "process_missed_sample", boom)
    with Session(db.get_engine()) as session:
        summary = rt.run_round(session, env, sandbox, rt.start_round(session), n=13)
    assert summary.status == "done" and summary.rules_added == 0
    assert {r["status"] for r in summary.rules} == {"rejected"}


# --- endpoints ----------------------------------------------------------------


@pytest.fixture
def client(env):
    from app.main import create_app
    with TestClient(create_app(), raise_server_exceptions=False) as c:
        yield c


def test_round_needs_admin_token(client):
    assert client.post("/api/redteam/round", json={"n": 3}).status_code == 401
    r = client.post("/api/redteam/round", json={"n": 3}, headers={"X-Admin-Token": "wrong"})
    assert r.status_code == 401 and r.json()["error"] == "unauthorized"


@pytest.mark.parametrize("n", [0, 51, "x"])
def test_round_rejects_bad_n(client, n):
    r = client.post("/api/redteam/round", json={"n": n}, headers={"X-Admin-Token": TOKEN})
    assert r.status_code == 400


def test_round_end_to_end_and_scoreboard_updates(client):
    empty = client.get("/api/redteam/scoreboard").json()
    assert empty["rounds"] == [] and empty["current"]["detection_rate"] is None

    r = client.post("/api/redteam/round", json={"n": 13}, headers={"X-Admin-Token": TOKEN})
    assert r.status_code == 202
    round_id = r.json()["round_id"]
    # TestClient runs the background task before returning; the UI polls this.
    status = client.get(f"/api/redteam/round/{round_id}").json()
    assert status["status"] == "done" and status["samples"] == 13
    assert status["detection_rate_after_retest"] > status["detection_rate"]

    board = client.get("/api/redteam/scoreboard").json()
    assert len(board["rounds"]) == 1 and board["rounds"][0]["round_id"] == round_id
    assert board["current"]["detection_rate"] == round(12 / 13, 4)
    assert board["current"]["rules_learned"] >= 1 and board["current"]["running_round"] is None
    assert board["misses_by_technique"] == {"RT_URDU_INJECTION": 1}
    assert any(rule["name"] == "Urdu_Hidayaat_Bhool" and rule["fp_count"] == 0
               and rule["technique"] == "RT_URDU_INJECTION"
               for rule in board["learned_rules"])

    # Second round: detection goes up on the scoreboard.
    client.post("/api/redteam/round", json={"n": 13}, headers={"X-Admin-Token": TOKEN})
    rates = [x["detection_rate"] for x in client.get("/api/redteam/scoreboard").json()["rounds"]]
    assert rates[1] > rates[0]


def test_round_endpoint_pads_partial_llm_plan_and_keeps_all_techniques(client, monkeypatch):
    calls = []

    def fake_plan(count, settings):
        calls.append(count)
        return [("RT_LEET", {"variant": 1})]

    monkeypatch.setattr("app.routes.redteam.red_agent.plan_tests", fake_plan)
    r = client.post("/api/redteam/round", json={"n": 13}, headers={"X-Admin-Token": TOKEN})
    assert r.status_code == 202
    assert calls == [13]
    round_id = r.json()["round_id"]
    status = client.get(f"/api/redteam/round/{round_id}").json()
    assert status["status"] == "done" and status["samples"] == 13
    assert {x["technique"] for x in status["results"]} == set(generators.TECHNIQUES)
    leet = next(x for x in status["results"] if x["technique"] == "RT_LEET")
    assert leet["params"] == {"variant": 1}
    # The planned Urdu miss is still covered, so the Rule Agent learns and re-test rises.
    assert status["detection_rate_after_retest"] > status["detection_rate"]


def test_round_from_db_after_restart(client):
    r = client.post("/api/redteam/round", json={"n": 2}, headers={"X-Admin-Token": TOKEN})
    rid = r.json()["round_id"]
    rt._rounds.clear()  # as after a restart
    got = client.get(f"/api/redteam/round/{rid}").json()
    assert got["status"] == "done" and len(got["results"]) == 2
    assert client.get("/api/redteam/round/99999").status_code == 404


def test_only_one_round_at_a_time(client):
    rt._running = 42
    try:
        r = client.post("/api/redteam/round", json={"n": 1}, headers={"X-Admin-Token": TOKEN})
        assert r.status_code == 409 and r.json()["error"] == "round_running"
    finally:
        rt._running = None
