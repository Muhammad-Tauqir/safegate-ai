"""Scan endpoints (specs.md 7)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, UploadFile
from fastapi.responses import JSONResponse

from app.config import Settings, get_settings
from app.errors import ApiError
from app.intake import save_upload
from app.models import Language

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
