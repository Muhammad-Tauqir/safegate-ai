"""Scan endpoints (specs.md 7)."""

from __future__ import annotations

import logging
import shutil

from fastapi import APIRouter, Depends, File, Form, UploadFile
from pydantic import BaseModel, Field
from fastapi.concurrency import run_in_threadpool
from sqlmodel import Session

from app import orchestrator
from app.config import Settings, get_settings
from app.db import get_session, load_scan, recent_scans
from app.errors import ApiError
from app.intake import is_job_id, save_upload
from app.models import Language, RecentScan, ScanResult
from app.sandbox_runner import Runner, SandboxUnavailable, get_runner

log = logging.getLogger("safegate")

router = APIRouter(prefix="/api")

RECENT_LIMIT = 20


@router.post("/scan/file", response_model=ScanResult)
async def scan_file(
    file: UploadFile = File(...),
    lang: str = Form("en"),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_session),
    runner: Runner = Depends(get_runner),
) -> ScanResult:
    """Upload -> sandbox scan -> ScanResult (issues #5, #6; specs.md 6.3).

    Blocking work (containers, LLM, DB) runs in a worker thread, off the event loop.
    """
    if lang not in {l.value for l in Language}:
        raise ApiError(400, "bad_language", "lang must be 'en' or 'ur'.")
    job = await save_upload(file, lang, settings)
    try:
        return await run_in_threadpool(orchestrator.scan_file, job, session, settings, runner)
    except orchestrator.ScannerBusy:
        shutil.rmtree(job.dir, ignore_errors=True)
        raise ApiError(429, "busy", "The scanner is busy. Please try again in a minute.") from None
    except SandboxUnavailable:
        log.exception("sandbox unavailable")
        shutil.rmtree(job.dir, ignore_errors=True)
        raise ApiError(500, "scanner_unavailable", "The scanner is not available right now. Please try again later.") from None


class UrlRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    lang: Language = Language.en


@router.post("/scan/url", response_model=ScanResult)
def scan_url(body: UrlRequest, settings: Settings = Depends(get_settings),
             session: Session = Depends(get_session)) -> ScanResult:
    """Check one link (issue #44; specs.md 8.9). Sync route: FastAPI runs it in a thread."""
    from app.link_analyzer import BadUrl
    lang = body.lang if isinstance(body.lang, str) else body.lang.value
    try:
        return orchestrator.scan_url(body.url, lang, session, settings)
    except BadUrl as exc:
        raise ApiError(400, "bad_url", f"That is not a web link we can check: {exc}.") from None


class TextRequest(BaseModel):
    text: str = Field(min_length=1, max_length=5000)
    lang: Language = Language.en


@router.post("/scan/text", response_model=ScanResult)
def scan_text(body: TextRequest, settings: Settings = Depends(get_settings),
              session: Session = Depends(get_session)) -> ScanResult:
    """Check a forwarded message (issue #45; specs.md 8.10). Sync route: runs in a thread."""
    if not body.text.strip():
        raise ApiError(400, "empty_text", "The message is empty.")
    lang = body.lang if isinstance(body.lang, str) else body.lang.value
    return orchestrator.scan_text(body.text, lang, session, settings)


@router.get("/scan/{job_id}", response_model=ScanResult)
def get_scan(job_id: str, session: Session = Depends(get_session)) -> ScanResult:
    """A finished scan, rebuilt from the DB, so it survives restarts (issue #8)."""
    result = load_scan(session, job_id) if is_job_id(job_id) else None
    if result is None:
        raise ApiError(404)
    return result


@router.get("/scans/recent", response_model=list[RecentScan])
def get_recent_scans(session: Session = Depends(get_session)) -> list[RecentScan]:
    """The last 20 scans for the home page (issue #9, F-DB-2).

    No job ids, file names or hashes: a job id is the download link for someone's cleaned file.
    """
    return recent_scans(session, RECENT_LIMIT)
