"""Message / scam analyzer and POST /api/scan/text (issue #45; specs.md 8.10)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import link_analyzer
from app import message_analyzer as ma
from app.config import Settings, get_settings
from app.redteam import generators
from app.scoring import score_findings

S = Settings(_env_file=None)
ROOT = Path(__file__).resolve().parent.parent
SCAM = (
    "Mubarak ho! BISP lucky draw mein aap ka Rs. 25,000 inaam nikla hai.\n"
    "Inaam lene ke liye apna CNIC number aur OTP code bhejein.\n"
    "Within 24 hours jawab na diya to account block ho jayega.\n"
)


@pytest.fixture(autouse=True)
def no_whois(monkeypatch):
    monkeypatch.setattr(link_analyzer, "_python_whois", lambda d: None)


def rule_ids(text: str) -> set[str]:
    return {f.id for f in ma.rule_findings(text)}


def analyze(text: str, **kw):
    kw.setdefault("use_llm", False)
    kw.setdefault("fetch", False)
    return ma.analyze_message(text, S, **kw)


# --- rule patterns ----------------------------------------------------------------


def test_scam_message_sample_is_suspicious_or_high_risk_with_reasons():
    report = analyze(SCAM)
    ids = {f.id for f in report.findings}
    assert {"SCAM_CREDENTIAL_REQUEST", "SCAM_PRIZE", "SCAM_AUTHORITY", "SCAM_URGENCY"} <= ids
    assert score_findings(report.findings, S).verdict in ("SUSPICIOUS", "HIGH_RISK")
    assert all(f.snippet and len(f.snippet) <= 80 for f in report.findings)


@pytest.mark.parametrize("text,expected", [
    ("Please send your OTP to verify your account", "SCAM_CREDENTIAL_REQUEST"),
    ("Apna code bhejein", "SCAM_CREDENTIAL_REQUEST"),
    ("اپنا پن کوڈ بتائیں", "SCAM_CREDENTIAL_REQUEST"),
    ("Share your CNIC and password with our agent", "SCAM_CREDENTIAL_REQUEST"),
    ("Congratulations! You have won a prize", "SCAM_PRIZE"),
    ("آپ کا انعام نکلا ہے", "SCAM_PRIZE"),
    ("Rs. 50,000 aap ke account mein", "SCAM_PRIZE"),
    ("This is the NADRA office calling", "SCAM_AUTHORITY"),
    ("Ehsaas program ki taraf se", "SCAM_AUTHORITY"),
    ("بینظیر انکم سپورٹ", "SCAM_AUTHORITY"),
    ("I am your bank manager", "SCAM_AUTHORITY"),
    ("Reply within 2 hours or lose access", "SCAM_URGENCY"),
    ("Foran rabta karein warna account band ho jayega", "SCAM_URGENCY"),
    ("فوری جواب دیں", "SCAM_URGENCY"),
])
def test_each_tactic_in_en_roman_urdu_and_urdu(text, expected):
    assert expected in rule_ids(text)


@pytest.mark.parametrize("text", [
    "Your OTP for HBL login is 482913. Do not share it with anyone.",
    "Apna OTP kisi ko na batayein. HBL",
    "اپنا پن کوڈ کبھی کسی کو نہ بتائیں",
    "Hi, are we meeting tomorrow at 5?",
    "Meeting code is 4411, see you",
    "Send me the code repo link",
    "Ammi ne kaha shaam ko ghar aa jana",
    "کل ملتے ہیں، ان شاء اللہ",
])
def test_normal_messages_and_otp_warnings_are_not_flagged(text):
    assert rule_ids(text) == set()


def test_zero_width_chars_do_not_hide_patterns():
    assert "SCAM_CREDENTIAL_REQUEST" in rule_ids("send your O\u200bT\u200bP now")


# --- links inside the message ---------------------------------------------------


def test_links_in_the_message_are_checked():
    report = analyze("Claim your reward at https://easypaisa-reward.top/claim now")
    assert "LOOKALIKE_DOMAIN" in {f.id for f in report.findings}
    assert report.info.urls_found == ["https://easypaisa-reward.top/claim"]


def test_red_team_lookalike_message_is_caught():
    sample = generators.build("RT_LOOKALIKE_URL")
    report = analyze(sample.data.decode())
    scored = score_findings(report.findings, S)
    assert generators.is_caught(sample, {f.id for f in scored.findings}, scored.verdict)


# --- LLM review only adds -------------------------------------------------------


def test_llm_can_only_add_a_flag():
    high = lambda s, u, st: json.dumps({"scam_likelihood": "high", "tactics": ["fake prize", "asks <b>OTP</b>"]})
    report = analyze("Hello, how are you?", use_llm=True, llm=high)
    flag = [f for f in report.findings if f.id == "SCAM_LLM_FLAG"]
    assert len(flag) == 1 and flag[0].severity == "medium" and "<" not in flag[0].detail

    low = lambda s, u, st: json.dumps({"scam_likelihood": "low", "tactics": []})
    report = analyze(SCAM, use_llm=True, llm=low)
    assert {"SCAM_CREDENTIAL_REQUEST", "SCAM_PRIZE"} <= {f.id for f in report.findings}  # nothing removed
    assert "SCAM_LLM_FLAG" not in {f.id for f in report.findings}


@pytest.mark.parametrize("raw", ["not json", '{"scam_likelihood": "maybe"}', "[]", ""])
def test_bad_llm_output_is_ignored(raw):
    report = analyze("hello", use_llm=True, llm=lambda s, u, st: raw)
    assert report.findings == []


def test_llm_failure_is_ignored():
    def boom(*a):
        raise RuntimeError("down")
    assert analyze(SCAM, use_llm=True, llm=boom).findings  # rules still there


def test_no_llm_keys_means_no_llm_call():
    # conftest clears the keys: the default path must quietly add nothing
    assert ma.analyze_message("hello", S, fetch=False).findings == []


# --- API --------------------------------------------------------------------------


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    from app.main import create_app
    with TestClient(create_app(), raise_server_exceptions=False) as c:
        yield c


def test_scan_text_endpoint(client):
    r = client.post("/api/scan/text", json={"text": SCAM, "lang": "ur"})
    assert r.status_code == 200
    body = r.json()
    assert body["type"] == "text" and body["verdict"] in ("SUSPICIOUS", "HIGH_RISK")
    assert body["text"]["length"] == len(SCAM)
    assert body["explanation"]["language"] == "ur" and body["explanation"]["reasons"]
    assert client.get(f"/api/scan/{body['job_id']}").json()["type"] == "text"


def test_scan_text_normal_message(client):
    r = client.post("/api/scan/text", json={"text": "Kal milte hain, 5 baje"})
    assert r.json()["verdict"] == "NO_THREATS_FOUND"


@pytest.mark.parametrize("payload", [{"text": ""}, {"text": "   "}, {}, {"text": "x" * 5001}])
def test_scan_text_rejects_bad_input(client, payload):
    assert client.post("/api/scan/text", json=payload).status_code == 400


def test_eval_script_finds_the_message_analyzer(tmp_path):
    import sys
    sys.path.insert(0, str(ROOT / "scripts"))
    import eval as ev
    p = tmp_path / "scam.txt"
    p.write_text(SCAM, encoding="utf-8")
    obs = ev.scan_message_text(p)
    assert obs.error is None and obs.verdict in ("SUSPICIOUS", "HIGH_RISK")
