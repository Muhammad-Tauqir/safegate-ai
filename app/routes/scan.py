"""Scan endpoints (specs.md 7)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, UploadFile
from fastapi.responses import JSONResponse
from sqlmodel import Session

from app.config import Settings, get_settings
from app.db import get_session, load_scan
from app.errors import ApiError
from app.intake import save_upload
from app.models import Language, ScanResult

router = APIRouter(prefix="/api")


@router.post("/scan/file", status_code=202)
async def scan_file(
    file: UploadFile = File(...),
    lang: str = Form("en"),
    settings: Settings = Depends(get_settings),
):
    """Accept an upload and create the job folder (issue #5).

    Until the orchestrator lands (issue #6) this answers 202 with the job id.
    #6 replaces the return value with the full ScanResult (specs.md 6.3).
    """
    if lang not in {l.value for l in Language}:
        raise ApiError(400, "bad_language", "lang must be 'en' or 'ur'.")
    job = await save_upload(file, lang, settings)
    return JSONResponse(
        status_code=202,
        content={"job_id": job.job_id, "status": "received", "file": job.display_name, "size": job.size},
    )


@router.get("/scan/{job_id}", response_model=ScanResult)
def get_scan(job_id: str, session: Session = Depends(get_session)) -> ScanResult:
    """A finished scan, rebuilt from the DB, so it survives restarts (issue #8)."""
    result = load_scan(session, job_id)
    if result is None:
        raise ApiError(404)
    return result
