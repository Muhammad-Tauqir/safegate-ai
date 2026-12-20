"""WhatsApp bot over the Twilio sandbox (specs.md 8.17; issue #38, F-IN-3).

The webhook (app/routes/whatsapp.py) gets Twilio's form fields
From, Body, NumMedia, MediaUrl0, MediaContentType0 and:

- checks X-Twilio-Signature against BASE_URL + path, so only Twilio can call it;
- "EN" / "UR" (or "اردو") switches the reply language for that number (default Urdu);
- media: downloads it from Twilio only (HTTPS, Twilio hosts, auth sent to
  api.twilio.com only, redirects checked hop by hop, size capped) and runs the
  normal file scan;
- a link or plain text: the link analyzer (#44) / message analyzer (#45) are
  not built yet, so the bot says so politely;
- replies within Twilio's timeout: if a scan takes longer than REPLY_WAIT_S the
  webhook answers "Scanning…" and the result is sent later through the REST API.

Replies are at most 1500 characters and never say a file is "safe".
"""

from __future__ import annotations

import logging
import re
import threading
from collections import OrderedDict
from collections.abc import Callable
from urllib.parse import urljoin, urlsplit
from xml.sax.saxutils import escape

import httpx

from app.config import Settings
from app.models import ScanResult

log = logging.getLogger("safegate.whatsapp")

REPLY_MAX = 1500
REPLY_WAIT_S = 10.0
MEDIA_TIMEOUT_S = 15.0
MAX_REDIRECTS = 3
DEFAULT_LANG = "ur"
LANG_MEMORY = 5000  # numbers remembered (in memory; a restart falls back to Urdu)

# Twilio media lives on api.twilio.com and redirects to its CDN.
AUTH_HOST = "api.twilio.com"
MEDIA_HOST_SUFFIXES = (".twilio.com", ".twiliocdn.com")
MEDIA_HOSTS = {"api.twilio.com", "media.twiliocdn.com", "mms.twiliocdn.com"}

URL_RE = re.compile(r"(https?://|www\.)\S+|\b[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|pk|net|org|top|xyz|info|io|co|me|app|link)\b(/\S*)?",
                    re.IGNORECASE)

# MediaContentType0 -> extension, so the file scan sees a claimed type like an upload.
MIME_EXT = {
    "application/pdf": "pdf",
    "application/msword": "doc",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
    "application/vnd.ms-word.document.macroenabled.12": "docm",
    "application/vnd.ms-excel": "xls",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
    "application/vnd.ms-powerpoint": "ppt",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": "pptx",
    "application/zip": "zip",
    "application/vnd.android.package-archive": "apk",
    "application/x-msdownload": "exe",
    "text/plain": "txt",
    "text/csv": "csv",
    "image/jpeg": "jpg",
    "image/png": "png",
    "image/webp": "webp",
}

TEXT = {
    "en": {
        "title": "🛡️ SafeGate AI",
        "verdict": "Verdict",
        "why": "Why:",
        "todo": "What to do:",
        "cleaned": "Cleaned file:",
        "disclaimer": "(No scanner is perfect.)",
        "scanning": "🛡️ SafeGate AI\nScanning your file… the result will follow in a moment.",
        "lang_set": "🛡️ SafeGate AI\nReplies are now in English. Send UR for Urdu.",
        "help": ("🛡️ SafeGate AI\nForward me a file (PDF, Word, Excel, ZIP…) and I will check it "
                 "for hidden risks.\nSend EN or UR to change the language."),
        "link_soon": ("🛡️ SafeGate AI\nLink checking on WhatsApp is coming soon. For now, please "
                      "forward the file itself."),
        "text_soon": ("🛡️ SafeGate AI\nMessage checking on WhatsApp is coming soon. For now, please "
                      "forward a file."),
        "media_error": "🛡️ SafeGate AI\nI could not download that file. Please send it again.",
        "too_large": "🛡️ SafeGate AI\nThat file is too large (max {mb} MB).",
        "busy": "🛡️ SafeGate AI\nThe scanner is busy. Please send the file again in a minute.",
        "failed": "🛡️ SafeGate AI\nThe scan could not finish. Please try again later.",
        "HIGH_RISK": "🔴 HIGH RISK",
        "SUSPICIOUS": "🟠 SUSPICIOUS",
        "NO_THREATS_FOUND": "⚪ NO THREATS FOUND",
    },
    "ur": {
        "title": "🛡️ SafeGate AI",
        "verdict": "نتیجہ",
        "why": "وجہ:",
        "todo": "کیا کریں:",
        "cleaned": "صاف شدہ فائل:",
        "disclaimer": "(کوئی بھی اسکینر مکمل نہیں ہوتا۔)",
        "scanning": "🛡️ SafeGate AI\nآپ کی فائل چیک ہو رہی ہے… نتیجہ چند لمحوں میں بھیجا جائے گا۔",
        "lang_set": "🛡️ SafeGate AI\nاب جوابات اردو میں ہوں گے۔ انگریزی کے لیے EN بھیجیں۔",
        "help": ("🛡️ SafeGate AI\nکوئی فائل (PDF، Word، Excel، ZIP…) بھیجیں، میں اس میں چھپے خطرات "
                 "چیک کروں گا۔\nزبان بدلنے کے لیے EN یا UR بھیجیں۔"),
        "link_soon": "🛡️ SafeGate AI\nواٹس ایپ پر لنک کی جانچ جلد آ رہی ہے۔ ابھی کے لیے فائل خود بھیجیں۔",
        "text_soon": "🛡️ SafeGate AI\nواٹس ایپ پر پیغام کی جانچ جلد آ رہی ہے۔ ابھی کے لیے فائل بھیجیں۔",
        "media_error": "🛡️ SafeGate AI\nفائل ڈاؤن لوڈ نہیں ہو سکی۔ براہ کرم دوبارہ بھیجیں۔",
        "too_large": "🛡️ SafeGate AI\nفائل بہت بڑی ہے (زیادہ سے زیادہ {mb} MB)۔",
        "busy": "🛡️ SafeGate AI\nاسکینر مصروف ہے۔ ایک منٹ بعد فائل دوبارہ بھیجیں۔",
        "failed": "🛡️ SafeGate AI\nاسکین مکمل نہیں ہو سکا۔ بعد میں دوبارہ کوشش کریں۔",
        "HIGH_RISK": "🔴 زیادہ خطرہ",
        "SUSPICIOUS": "🟠 مشکوک",
        "NO_THREATS_FOUND": "⚪ کوئی خطرہ نہیں ملا",
    },
}


# --- language per number ---------------------------------------------------------

_langs: OrderedDict[str, str] = OrderedDict()
_langs_lock = threading.Lock()


def get_lang(number: str) -> str:
    with _langs_lock:
        return _langs.get(number, DEFAULT_LANG)


def set_lang(number: str, lang: str) -> None:
    with _langs_lock:
        _langs[number] = lang
        _langs.move_to_end(number)
        while len(_langs) > LANG_MEMORY:
            _langs.popitem(last=False)


def lang_command(body: str) -> str | None:
    word = body.strip().strip(".!").lower()
    if word in {"en", "english", "انگریزی"}:
        return "en"
    if word in {"ur", "urdu", "اردو"}:
        return "ur"
    return None


# --- request checks -------------------------------------------------------------


def webhook_url(settings: Settings, path: str) -> str:
    """The public URL Twilio signed: behind Caddy the request URL is the internal one."""
    return settings.BASE_URL.rstrip("/") + path


def signature_ok(settings: Settings, url: str, params: dict[str, str], signature: str | None) -> bool:
    if not settings.TWILIO_AUTH_TOKEN or not signature:
        return False
    from twilio.request_validator import RequestValidator
    return RequestValidator(settings.TWILIO_AUTH_TOKEN).validate(url, params, signature)


def is_media_host(host: str | None) -> bool:
    host = (host or "").lower().rstrip(".")
    return host in MEDIA_HOSTS or host.endswith(MEDIA_HOST_SUFFIXES)


def safe_media_url(url: str) -> bool:
    parts = urlsplit(url or "")
    return parts.scheme == "https" and is_media_host(parts.hostname) and not parts.username and parts.port in (None, 443)


class MediaError(Exception):
    pass


class MediaTooLarge(MediaError):
    pass


def download_media(url: str, settings: Settings, client: httpx.Client | None = None) -> bytes:
    """Fetch Twilio media. Basic auth goes to api.twilio.com only; each redirect is
    checked (HTTPS + Twilio host) before it is followed; the body is capped."""
    if not safe_media_url(url):
        raise MediaError(f"not a Twilio media URL: {urlsplit(url or '').hostname!r}")
    limit = settings.max_upload_bytes
    own = client is None
    client = client or httpx.Client(timeout=MEDIA_TIMEOUT_S, follow_redirects=False)
    try:
        for _ in range(MAX_REDIRECTS + 1):
            host = urlsplit(url).hostname
            auth = (settings.TWILIO_ACCOUNT_SID, settings.TWILIO_AUTH_TOKEN) if host == AUTH_HOST else None
            with client.stream("GET", url, auth=auth) as resp:
                if resp.is_redirect:
                    nxt = urljoin(url, resp.headers.get("location", ""))
                    if not safe_media_url(nxt):
                        raise MediaError(f"redirect to a non-Twilio host: {urlsplit(nxt).hostname!r}")
                    url = nxt
                    continue
                if resp.status_code != 200:
                    raise MediaError(f"media download returned {resp.status_code}")
                declared = resp.headers.get("content-length")
                if declared and declared.isdigit() and int(declared) > limit:
                    raise MediaTooLarge()
                data = bytearray()
                for chunk in resp.iter_bytes():
                    data += chunk
                    if len(data) > limit:
                        raise MediaTooLarge()
                return bytes(data)
        raise MediaError("too many redirects")
    except httpx.HTTPError as exc:
        raise MediaError(f"{type(exc).__name__}") from exc
    finally:
        if own:
            client.close()


def media_filename(content_type: str | None) -> str:
    mime = (content_type or "").split(";")[0].strip().lower()
    ext = MIME_EXT.get(mime)
    return f"whatsapp_file.{ext}" if ext else "whatsapp_file"


def looks_like_link(body: str) -> bool:
    return bool(URL_RE.search(body or ""))


# --- replies ----------------------------------------------------------------------


def clip(text: str, limit: int = REPLY_MAX) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def format_result(result: ScanResult, lang: str, settings: Settings) -> str:
    t = TEXT.get(lang, TEXT["en"])
    verdict = str(getattr(result.verdict, "value", result.verdict))
    lines = [t["title"], f"{t['verdict']}: {t.get(verdict, verdict)} ({result.score}/100)"]
    exp = result.explanation
    if exp.summary:
        lines.append(exp.summary)
    if exp.reasons:
        lines.append(t["why"])
        lines += [f"{i}. {r}" for i, r in enumerate(exp.reasons[:3], start=1)]
    if exp.actions:
        lines.append(f"{t['todo']} {exp.actions[0]}")
    tail = [t["disclaimer"]]
    if result.disarm and result.disarm.available and result.disarm.download_url:
        tail.insert(0, f"{t['cleaned']} {settings.BASE_URL.rstrip('/')}{result.disarm.download_url}")
    # Trim the body, never the download link or the disclaimer.
    tail_text = "\n".join(tail)
    body = clip("\n".join(lines), REPLY_MAX - len(tail_text) - 1)
    return f"{body}\n{tail_text}"


def message(key: str, lang: str, **kw) -> str:
    return TEXT.get(lang, TEXT["en"])[key].format(**kw)


def twiml(text: str | None) -> str:
    if text is None:
        return '<?xml version="1.0" encoding="UTF-8"?><Response/>'
    return f'<?xml version="1.0" encoding="UTF-8"?><Response><Message>{escape(clip(text))}</Message></Response>'


Sender = Callable[[str, str, Settings], None]


def send_rest(to: str, text: str, settings: Settings) -> None:
    """Send a WhatsApp message through Twilio's REST API (for results after 'Scanning…')."""
    from twilio.rest import Client
    Client(settings.TWILIO_ACCOUNT_SID, settings.TWILIO_AUTH_TOKEN).messages.create(
        from_=settings.TWILIO_WHATSAPP_FROM, to=to, body=clip(text))
