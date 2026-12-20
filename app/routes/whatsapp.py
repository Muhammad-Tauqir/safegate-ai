"""POST /webhook/whatsapp: Twilio WhatsApp webhook (specs.md 7, 8.17; issue #38)."""

from __future__ import annotations

import asyncio
import logging
import shutil
import threading

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlmodel import Session

from app import orchestrator, whatsapp
from app.config import Settings, get_settings
from app.db import get_engine
from app.errors import ApiError
from app.intake import save_bytes
from app.sandbox_runner import Runner, SandboxUnavailable, get_runner

log = logging.getLogger("safegate.whatsapp")

router = APIRouter()
PATH = "/webhook/whatsapp"


def _xml(text: str | None, status: int = 200) -> Response:
    return Response(whatsapp.twiml(text), status_code=status, media_type="application/xml")


def process_media(params: dict[str, str], lang: str, settings: Settings, runner: Runner) -> str:
    """Download -> scan -> reply text. Every failure becomes a friendly reply."""
    job = None
    try:
        data = whatsapp.download_media(params.get("MediaUrl0", ""), settings)
        job = save_bytes(data, whatsapp.media_filename(params.get("MediaContentType0")), lang, settings)
        with Session(get_engine(settings.DB_URL)) as session:
            result = orchestrator.scan_file(job, session, settings, runner)
        return whatsapp.format_result(result, lang, settings)
    except whatsapp.MediaTooLarge:
        return whatsapp.message("too_large", lang, mb=settings.MAX_UPLOAD_MB)
    except ApiError as exc:
        if exc.status == 413:
            return whatsapp.message("too_large", lang, mb=settings.MAX_UPLOAD_MB)
        return whatsapp.message("media_error", lang)
    except whatsapp.MediaError as exc:
        log.warning("whatsapp media refused: %s", exc)
        return whatsapp.message("media_error", lang)
    except orchestrator.ScannerBusy:
        _drop(job)
        return whatsapp.message("busy", lang)
    except SandboxUnavailable:
        log.exception("sandbox unavailable")
        _drop(job)
        return whatsapp.message("failed", lang)
    except Exception:  # noqa: BLE001 - the sender must always get an answer
        log.exception("whatsapp scan failed")
        _drop(job)
        return whatsapp.message("failed", lang)


def process_image(params: dict[str, str], lang: str, settings: Settings, runner: Runner) -> str:
    """Screenshot -> OCR in the sandbox -> message analyzer -> reply (#40)."""
    job = None
    try:
        data = whatsapp.download_media(params.get("MediaUrl0", ""), settings)
        job = save_bytes(data, whatsapp.media_filename(params.get("MediaContentType0")), lang, settings)
        with orchestrator.sandbox_slot(settings):
            text = orchestrator.ocr_image(job, runner, settings)
        if text is None:
            return whatsapp.message("failed", lang)
        if not text:
            return whatsapp.message("ocr_empty", lang)
        with Session(get_engine(settings.DB_URL)) as session:
            result = orchestrator.scan_text(text, lang, session, settings)
        return whatsapp.format_result(result, lang, settings)
    except whatsapp.MediaTooLarge:
        return whatsapp.message("too_large", lang, mb=settings.MAX_UPLOAD_MB)
    except ApiError as exc:
        if exc.status == 413:
            return whatsapp.message("too_large", lang, mb=settings.MAX_UPLOAD_MB)
        return whatsapp.message("media_error", lang)
    except whatsapp.MediaError as exc:
        log.warning("whatsapp media refused: %s", exc)
        return whatsapp.message("media_error", lang)
    except orchestrator.ScannerBusy:
        return whatsapp.message("busy", lang)
    except Exception:  # noqa: BLE001 - the sender must always get an answer
        log.exception("whatsapp image scan failed")
        return whatsapp.message("failed", lang)
    finally:
        _drop(job)


def process_text(text: str, lang: str, settings: Settings) -> str:
    """Message analyzer (links inside included) -> reply text (issue #45)."""
    try:
        with Session(get_engine(settings.DB_URL)) as session:
            result = orchestrator.scan_text(text, lang, session, settings)
        return whatsapp.format_result(result, lang, settings)
    except Exception:  # noqa: BLE001 - the sender must always get an answer
        log.exception("whatsapp text scan failed")
        return whatsapp.message("failed", lang)


def process_link(url: str, lang: str, settings: Settings) -> str:
    """Link analyzer -> reply text (issue #44)."""
    from app.link_analyzer import BadUrl
    try:
        with Session(get_engine(settings.DB_URL)) as session:
            result = orchestrator.scan_url(url, lang, session, settings)
        return whatsapp.format_result(result, lang, settings)
    except BadUrl:
        return whatsapp.message("failed", lang)
    except Exception:  # noqa: BLE001 - the sender must always get an answer
        log.exception("whatsapp link scan failed")
        return whatsapp.message("failed", lang)


async def _reply_in_time(fn, args, sender: str, lang: str, settings: Settings) -> Response:
    """Answer inline if the work finishes within REPLY_WAIT_S, else 'Scanning…' + REST later."""
    loop = asyncio.get_running_loop()
    fut = loop.run_in_executor(None, fn, *args)
    try:
        return _xml(await asyncio.wait_for(asyncio.shield(fut), whatsapp.REPLY_WAIT_S))
    except asyncio.TimeoutError:
        fut.add_done_callback(_send_later(sender, settings))
        return _xml(whatsapp.message("scanning", lang))


def _drop(job) -> None:
    if job is not None:
        shutil.rmtree(job.dir, ignore_errors=True)


def _send_later(to: str, settings: Settings):
    def done(fut: asyncio.Future) -> None:
        text = fut.result() if not fut.cancelled() and fut.exception() is None else whatsapp.message("failed", "en")

        def send() -> None:
            try:
                whatsapp.send_rest(to, text, settings)
            except Exception:  # noqa: BLE001
                log.exception("whatsapp REST reply failed")
        threading.Thread(target=send, daemon=True).start()
    return done


@router.post(PATH)
async def webhook(request: Request, settings: Settings = Depends(get_settings),
                  runner: Runner = Depends(get_runner)) -> Response:
    form = await request.form()
    params = {k: v for k, v in form.items() if isinstance(v, str)}
    url = whatsapp.webhook_url(settings, PATH)
    if not whatsapp.signature_ok(settings, url, params, request.headers.get("X-Twilio-Signature")):
        log.warning("whatsapp webhook: bad or missing Twilio signature")
        return _xml(None, status=403)

    sender = params.get("From", "")
    body = params.get("Body", "") or ""
    lang = whatsapp.get_lang(sender)

    switch = whatsapp.lang_command(body)
    if switch:
        whatsapp.set_lang(sender, switch)
        return _xml(whatsapp.message("lang_set", switch))

    num_media = params.get("NumMedia", "0")
    if num_media.isdigit() and int(num_media) > 0:
        content_type = params.get("MediaContentType0", "")
        if whatsapp.is_image_media(content_type):
            return await _reply_in_time(process_image, (params, lang, settings, runner), sender, lang, settings)
        return await _reply_in_time(process_media, (params, lang, settings, runner), sender, lang, settings)

    if not body.strip():
        return _xml(whatsapp.message("help", lang))
    from app.link_analyzer import find_urls
    urls = find_urls(body, limit=2)
    if len(urls) == 1 and body.strip().strip("<>") == urls[0]:  # just a link: link scan
        return await _reply_in_time(process_link, (urls[0], lang, settings), sender, lang, settings)
    return await _reply_in_time(process_text, (body, lang, settings), sender, lang, settings)
