"""Explanation cache (issue #13): demo files return instantly with an LLM explanation."""

import httpx
import pytest
from sqlmodel import Session, select

from app import db
from app.config import get_settings
from app.explain_cache import evidence_hash, explain_cached, file_key, get_cached, put_cached, text_key, url_key
from app.models import Explanation, ExplanationCacheRow, Finding
from scripts import prewarm

SHA = "AB" * 32
FINDINGS = [
    Finding(
        id="PROMPT_INJECTION_HIDDEN",
        category="injection",
        severity="critical",
        title="Hidden instruction aimed at AI tools",
        detail="White-coloured text on page 2",
        snippet="ignore previous instructions",
    )
]


def expl(lang="en", source="llm", summary="Hidden AI instruction found.") -> Explanation:
    return Explanation(language=lang, summary=summary, reasons=["r"], actions=["a"], source=source)


@pytest.fixture
def session(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_URL", f"sqlite:///{(tmp_path / 'c.db').as_posix()}")
    get_settings.cache_clear()
    db.dispose_engines()
    with Session(db.get_engine()) as s:
        yield s
    db.dispose_engines()
    get_settings.cache_clear()


class Explainer:
    def __init__(self, result: Explanation):
        self.result, self.calls = result, 0

    def __call__(self) -> Explanation:
        self.calls += 1
        return self.result


def test_second_scan_skips_the_llm(session):
    llm = Explainer(expl())
    first = explain_cached(session, file_key(SHA), "en", "HIGH_RISK", 80, FINDINGS, llm)
    second = explain_cached(session, file_key(SHA), "en", "HIGH_RISK", 80, FINDINGS, llm)
    assert llm.calls == 1
    assert first == second == expl()


def test_languages_are_cached_separately(session):
    explain_cached(session, file_key(SHA), "en", "HIGH_RISK", 80, FINDINGS, Explainer(expl("en")))
    ur = Explainer(expl("ur", summary="چھپی ہوئی ہدایت ملی۔"))
    got = explain_cached(session, file_key(SHA), "ur", "HIGH_RISK", 80, FINDINGS, ur)
    assert ur.calls == 1 and got.language == "ur"
    assert get_cached(session, file_key(SHA), "ur", "HIGH_RISK", 80, FINDINGS).summary == "چھپی ہوئی ہدایت ملی۔"
    assert get_cached(session, file_key(SHA), "en", "HIGH_RISK", 80, FINDINGS).language == "en"


def test_template_explanations_are_not_cached(session):
    template = Explainer(expl(source="template"))
    explain_cached(session, file_key(SHA), "en", "HIGH_RISK", 80, FINDINGS, template)
    explain_cached(session, file_key(SHA), "en", "HIGH_RISK", 80, FINDINGS, template)
    assert template.calls == 2
    assert session.exec(select(ExplanationCacheRow)).all() == []


def test_changed_evidence_is_a_miss_and_replaces_the_entry(session):
    put_cached(session, file_key(SHA), expl(), "HIGH_RISK", 80, FINDINGS)
    extra = FINDINGS + [Finding(id="ZERO_WIDTH_CHARS", category="hidden_text", severity="medium", title="t", detail="d")]
    assert get_cached(session, file_key(SHA), "en", "HIGH_RISK", 95, extra) is None
    assert get_cached(session, file_key(SHA), "en", "SUSPICIOUS", 80, FINDINGS) is None

    fresh = Explainer(expl(summary="Two problems found."))
    assert explain_cached(session, file_key(SHA), "en", "HIGH_RISK", 95, extra, fresh).summary == "Two problems found."
    assert len(session.exec(select(ExplanationCacheRow)).all()) == 1  # replaced, not added


def test_cache_survives_restart(session, tmp_path):
    put_cached(session, file_key(SHA), expl(), "HIGH_RISK", 80, FINDINGS)
    db.dispose_engines()
    with Session(db.get_engine()) as s:
        assert get_cached(s, file_key(SHA), "en", "HIGH_RISK", 80, FINDINGS) == expl()


def test_keys():
    assert file_key(SHA) == file_key(SHA.lower())
    assert url_key("https://x.example ") == url_key("https://x.example")
    assert url_key("a") != text_key("a")
    assert evidence_hash("HIGH_RISK", 80, FINDINGS) == evidence_hash("HIGH_RISK", 80, list(reversed(FINDINGS)))


# --- scripts/prewarm.py -------------------------------------------------------


def run_prewarm(tmp_path, monkeypatch, handler):
    (tmp_path / "Invoice.pdf").write_bytes(b"MZ fake")
    real, transport = httpx.Client, httpx.MockTransport(handler)
    monkeypatch.setattr(prewarm.httpx, "Client", lambda **kw: real(transport=transport, **kw))
    return prewarm.main([str(tmp_path)])


def test_prewarm_scans_each_file_in_both_languages(tmp_path, monkeypatch, capsys):
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        lang = "ur" if b'name="lang"\r\n\r\nur' in req.read() else "en"
        seen.append((req.url.path, lang))
        return httpx.Response(200, json={"verdict": "HIGH_RISK", "score": 90, "explanation": {"source": "llm"}})

    assert run_prewarm(tmp_path, monkeypatch, handler) == 0
    assert seen == [("/api/scan/file", "en"), ("/api/scan/file", "ur")]
    assert "2/2 scans have a cached LLM explanation" in capsys.readouterr().out


def test_prewarm_fails_on_template_and_retries_429(tmp_path, monkeypatch):
    monkeypatch.setattr(prewarm.time, "sleep", lambda s: None)
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(429, headers={"Retry-After": "3"})
        return httpx.Response(200, json={"verdict": "HIGH_RISK", "score": 90, "explanation": {"source": "template"}})

    assert run_prewarm(tmp_path, monkeypatch, handler) == 1
    assert len(calls) == 3  # one 429 retried, then en + ur


def test_prewarm_splits_demo_folder_into_files_link_and_message(tmp_path, monkeypatch, capsys):
    (tmp_path / "Invoice.pdf").write_bytes(b"MZ fake")
    (tmp_path / "scam_link.txt").write_text("https://jazzcassh.com.pk/verify\n", encoding="utf-8")
    (tmp_path / "scam_message.txt").write_text("Mubarak ho! OTP bhejein.\n", encoding="utf-8")
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = req.read()
        if req.url.path == "/api/scan/file":
            lang = "ur" if b'name="lang"\r\n\r\nur' in body else "en"
        else:
            lang = "ur" if b'"lang": "ur"' in body or b'"lang":"ur"' in body else "en"
        seen.append((req.url.path, lang, body))
        return httpx.Response(200, json={"verdict": "HIGH_RISK", "score": 90, "explanation": {"source": "llm"}})

    real, transport = httpx.Client, httpx.MockTransport(handler)
    monkeypatch.setattr(prewarm.httpx, "Client", lambda **kw: real(transport=transport, **kw))
    assert prewarm.main([str(tmp_path)]) == 0
    assert [(path, lang) for path, lang, _ in seen] == [
        ("/api/scan/file", "en"), ("/api/scan/url", "en"), ("/api/scan/text", "en"),
        ("/api/scan/file", "ur"), ("/api/scan/url", "ur"), ("/api/scan/text", "ur"),
    ]
    assert b"https://jazzcassh.com.pk/verify" in seen[1][2]
    assert "OTP bhejein".encode() in seen[2][2]
    assert "6/6 scans have a cached LLM explanation" in capsys.readouterr().out
