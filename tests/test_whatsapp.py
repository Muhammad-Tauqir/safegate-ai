"""WhatsApp bot / Twilio webhook (issue #38; specs.md 8.17)."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

import httpx
import pytest
from fastapi.testclient import TestClient
from twilio.request_validator import RequestValidator

from app import whatsapp
from app.config import Settings, get_settings
from app.models import DisarmInfo, Explanation, FileInfo, ScanResult

TOKEN = "twilio-test-auth-token"
BASE = "https://safegate.example.org"
URL = BASE + "/webhook/whatsapp"
PHONE = "whatsapp:+923001234567"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("BASE_URL", BASE)
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", TOKEN)
    monkeypatch.setenv("TWILIO_ACCOUNT_SID", "AC123")
    get_settings.cache_clear()
    whatsapp._langs.clear()
    from app.main import create_app
    with TestClient(create_app(), raise_server_exceptions=False) as c:
        yield c


def post(client, sign=True, **fields):
    params = {"From": PHONE, "Body": "", "NumMedia": "0", **fields}
    headers = {"X-Twilio-Signature": RequestValidator(TOKEN).compute_signature(URL, params)} if sign else {}
    return client.post("/webhook/whatsapp", data=params, headers=headers)


def text_of(resp) -> str:
    assert resp.headers["content-type"].startswith("application/xml")
    return resp.text


# --- signature ------------------------------------------------------------------


def test_unsigned_or_forged_requests_are_refused(client):
    assert post(client, sign=False, Body="hi").status_code == 403
    r = client.post("/webhook/whatsapp", data={"From": PHONE, "Body": "hi"},
                    headers={"X-Twilio-Signature": "forged"})
    assert r.status_code == 403
    # Signed for different params: refused.
    sig = RequestValidator(TOKEN).compute_signature(URL, {"From": PHONE, "Body": "a"})
    r = client.post("/webhook/whatsapp", data={"From": PHONE, "Body": "b"}, headers={"X-Twilio-Signature": sig})
    assert r.status_code == 403


def test_no_auth_token_configured_refuses_everything(client, monkeypatch):
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "")
    get_settings.cache_clear()
    assert post(client, Body="hi").status_code == 403


# --- language and text ----------------------------------------------------------


def test_default_urdu_and_en_ur_switch_per_number(client):
    assert "زبان" in text_of(post(client, Body=""))  # help, Urdu by default
    assert "English" in text_of(post(client, Body="EN"))
    assert "Forward me a file" in text_of(post(client, Body=""))
    # Another number still gets Urdu.
    assert "زبان" in text_of(post(client, From="whatsapp:+923009999999", Body=""))
    assert "اردو" in text_of(post(client, Body="ur"))
    assert "زبان" in text_of(post(client, Body=""))


def test_links_and_text_are_checked(client, monkeypatch):
    from app import link_analyzer
    monkeypatch.setattr(link_analyzer, "_python_whois", lambda d: None)
    post(client, Body="EN")
    reply = text_of(post(client, Body="https://easypaisa-reward.top/x"))
    assert "Verdict:" in reply and "NO THREATS" not in reply
    assert "Verdict:" in text_of(post(client, Body="visit jazzcash-bonus.top today"))
    scam = text_of(post(client, Body="Mubarak ho! Aap ka inaam nikla hai, OTP code bhejein foran"))
    assert "Verdict:" in scam and "NO THREATS" not in scam
    assert "NO THREATS FOUND" in text_of(post(client, Body="Hi"))


# --- media --------------------------------------------------------------------


def test_media_is_scanned_and_reply_is_formatted(client, monkeypatch, sandbox):
    seen = {}

    def fake_download(url, settings, client=None):
        seen["url"] = url
        return b"hello, plain text file"
    monkeypatch.setattr(whatsapp, "download_media", fake_download)
    media = "https://api.twilio.com/2010-04-01/Accounts/AC123/Messages/MM1/Media/ME1"
    r = post(client, NumMedia="1", MediaUrl0=media, MediaContentType0="text/plain")
    body = text_of(r)
    assert r.status_code == 200 and seen["url"] == media
    assert "SafeGate AI" in body and "نتیجہ" in body and "/100" in body
    assert "analyze" in sandbox.steps
    assert len(body) < 1700  # 1500 chars + XML wrapper


def test_slow_scan_replies_scanning_then_sends_result_by_rest(client, monkeypatch):
    sent, done = [], threading.Event()
    monkeypatch.setattr(whatsapp, "REPLY_WAIT_S", 0.05)

    def slow_download(url, settings, client=None):
        time.sleep(0.4)
        return b"hello"
    monkeypatch.setattr(whatsapp, "download_media", slow_download)

    def fake_send(to, text, settings):
        sent.append((to, text))
        done.set()
    monkeypatch.setattr(whatsapp, "send_rest", fake_send)
    post(client, Body="EN")
    r = post(client, NumMedia="1", MediaUrl0="https://api.twilio.com/x", MediaContentType0="text/plain")
    assert "Checking it now" in text_of(r)
    assert done.wait(10)
    assert sent[0][0] == PHONE and "Verdict" in sent[0][1]


def test_image_media_is_ocred_and_checked_by_message_analyzer(client, monkeypatch, sandbox):
    media = "https://api.twilio.com/2010-04-01/Accounts/AC123/Messages/MM2/Media/ME2"
    seen = {}

    def fake_download(url, settings, client=None):
        seen["url"] = url
        return b"\x89PNG fake screenshot bytes"

    scanned = {}

    def fake_ocr(job_dir, argv):
        from pathlib import Path
        (Path(job_dir) / "ocr.txt").write_text(
            "Mubarak ho! BISP lucky draw mein aap ka Rs. 25,000 inaam nikla hai. "
            "Apna CNIC number aur OTP code bhejein. Within 24 hours account block ho jayega.",
            encoding="utf-8",
        )

    monkeypatch.setattr(whatsapp, "download_media", fake_download)
    sandbox.handlers["ocr"] = fake_ocr

    # The message analyzer runs in-process; capture its findings via a small wrapper.
    from app import orchestrator
    real_scan_text = orchestrator.scan_text

    def spy_scan_text(text, lang, session, settings, *a, **k):
        result = real_scan_text(text, lang, session, settings, *a, **k)
        scanned["result"] = result
        return result

    monkeypatch.setattr(orchestrator, "scan_text", spy_scan_text)
    post(client, Body="EN")
    r = post(client, NumMedia="1", MediaUrl0=media, MediaContentType0="image/jpeg")
    body = text_of(r)
    assert r.status_code == 200 and seen["url"] == media
    assert "ocr" in sandbox.steps and "analyze" not in sandbox.steps
    assert "Verdict:" in body and "NO THREATS" not in body
    result = scanned["result"]
    assert result.type == "text"
    ids = {f.id for f in result.findings}
    assert {"SCAM_CREDENTIAL_REQUEST", "SCAM_PRIZE", "SCAM_URGENCY"} <= ids
    assert result.text is not None and result.text.length > 0


def test_image_without_readable_text_gets_a_clear_reply(client, monkeypatch, sandbox):
    from pathlib import Path
    monkeypatch.setattr(whatsapp, "download_media", lambda url, settings, client=None: b"\x89PNG blank")
    def fake_ocr(job_dir, argv):
        (Path(job_dir) / "ocr.txt").write_text("", encoding="utf-8")

    sandbox.handlers["ocr"] = fake_ocr
    post(client, Body="EN")
    body = text_of(post(client, NumMedia="1", MediaUrl0="https://api.twilio.com/x", MediaContentType0="image/png"))
    assert "could not read any text" in body


def test_image_ocr_failure_gets_a_friendly_reply(client, monkeypatch, sandbox):
    from app.sandbox_runner import RunResult
    monkeypatch.setattr(whatsapp, "download_media", lambda url, settings, client=None: b"\x89PNG broken")
    sandbox.handlers["ocr"] = lambda d, a: RunResult(returncode=1, timed_out=False, seconds=0.1, stderr="bad image")
    post(client, Body="EN")
    body = text_of(post(client, NumMedia="1", MediaUrl0="https://api.twilio.com/x", MediaContentType0="image/png"))
    assert "could not finish" in body


def test_bad_media_url_gets_a_friendly_reply(client):
    post(client, Body="EN")
    r = post(client, NumMedia="1", MediaUrl0="https://evil.example.com/steal", MediaContentType0="application/pdf")
    assert "could not download" in text_of(r)


# --- download_media safety -------------------------------------------------------


def settings_for_download(mb: int = 10) -> Settings:
    return Settings(_env_file=None, TWILIO_ACCOUNT_SID="AC123", TWILIO_AUTH_TOKEN=TOKEN, MAX_UPLOAD_MB=mb)


@pytest.mark.parametrize("url", [
    "http://api.twilio.com/x",                 # not HTTPS
    "https://api.twilio.com.evil.com/x",       # look-alike host
    "https://evil.com/api.twilio.com",
    "https://user@api.twilio.com/x",
    "https://api.twilio.com:8443/x",
    "",
])
def test_download_refuses_non_twilio_urls(url):
    with pytest.raises(whatsapp.MediaError):
        whatsapp.download_media(url, settings_for_download())


def test_download_sends_auth_only_to_api_twilio_and_follows_cdn_redirect():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.url.host, request.headers.get("authorization")))
        if request.url.host == "api.twilio.com":
            return httpx.Response(307, headers={"location": "https://mms.twiliocdn.com/abc"})
        return httpx.Response(200, content=b"file-bytes")

    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        data = whatsapp.download_media("https://api.twilio.com/media/1", settings_for_download(), c)
    assert data == b"file-bytes"
    assert calls[0][0] == "api.twilio.com" and calls[0][1].startswith("Basic ")
    assert calls[1] == ("mms.twiliocdn.com", None)


def test_download_refuses_redirect_off_twilio():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.twilio.com":
            return httpx.Response(302, headers={"location": "https://169.254.169.254/latest"})
        raise AssertionError("must not be fetched")

    with httpx.Client(transport=httpx.MockTransport(handler)) as c, pytest.raises(whatsapp.MediaError):
        whatsapp.download_media("https://api.twilio.com/media/1", settings_for_download(), c)


def test_download_caps_size():
    big = b"x" * (1024 * 1024 + 1)
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=big))) as c, \
            pytest.raises(whatsapp.MediaTooLarge):
        whatsapp.download_media("https://api.twilio.com/media/1", settings_for_download(mb=1), c)


# --- formatting -------------------------------------------------------------------


def _result(verdict="HIGH_RISK", reasons=None, download="/api/download/abc123abc123") -> ScanResult:
    return ScanResult(
        job_id="abc123abc123", type="file", verdict=verdict, score=85,
        explanation=Explanation(language="en", summary="Hidden instructions found.",
                                reasons=reasons or ["r1", "r2", "r3", "r4"], actions=["Do not open it."],
                                source="template"),
        file=FileInfo(name="x.docx", size=1, sha256="0" * 64, claimed_ext="docx"),
        disarm=DisarmInfo(available=bool(download), download_url=download),
        created_at=datetime.now(timezone.utc),
    )


def test_format_result_layout_and_never_safe():
    s = Settings(_env_file=None, BASE_URL=BASE)
    text = whatsapp.format_result(_result(), "en", s)
    assert text.startswith("🛡️ SafeGate AI\nVerdict: 🔴 HIGH RISK (85/100)")
    assert "1. r1" in text and "3. r3" in text and "4. r4" not in text
    assert f"Cleaned file: {BASE}/api/download/abc123abc123" in text
    assert text.endswith("(No scanner is perfect.)")
    clean = whatsapp.format_result(_result("NO_THREATS_FOUND", download=None), "ur", s)
    assert "کوئی خطرہ نہیں ملا" in clean and "safe" not in clean.replace("SafeGate", "").lower()


def test_long_reply_is_clipped_but_keeps_link_and_disclaimer():
    s = Settings(_env_file=None, BASE_URL=BASE)
    text = whatsapp.format_result(_result(reasons=["x" * 900] * 3), "en", s)
    assert len(text) <= whatsapp.REPLY_MAX
    assert "/api/download/abc123abc123" in text and text.endswith("(No scanner is perfect.)")


def test_media_filename_from_content_type():
    assert whatsapp.media_filename("application/pdf") == "whatsapp_file.pdf"
    assert whatsapp.media_filename("application/vnd.openxmlformats-officedocument.wordprocessingml.document; x=y") \
        == "whatsapp_file.docx"
    assert whatsapp.media_filename("application/x-unknown") == "whatsapp_file"
