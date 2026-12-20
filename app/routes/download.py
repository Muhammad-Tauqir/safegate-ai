"""GET /api/download/{job_id}: the cleaned copy of a scanned file (specs.md 7, issue #9).

Served only when all of these hold, otherwise 404 (never a hint which one failed):
  - job_id has the shape new_job_id() produces (so it is safe as a folder name)
  - the scan is in the DB, is a file scan, and its disarm block says available=true
    (the orchestrator sets that only when the re-scan of the cleaned copy passed, #24)
  - the scan is younger than JOB_TTL_MINUTES, even if the cleanup job (#10) has not run yet
  - DATA_DIR/jobs/<job_id>/cleaned.<ext> exists, as named by the sandbox's disarm.json
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Depends
from fastapi.responses import FileResponse
from sqlmodel import Session, select

from app.config import Settings, get_settings
from app.db import get_session
from app.errors import ApiError
from app.intake import is_job_id
from app.models import ScanRow, ScanType

router = APIRouter(prefix="/api")

CLEANED_RE = re.compile(r"cleaned\.([a-z0-9]{1,10})")

# Real types for formats we disarm, so phones open the file in the right app.
# Anything else goes out as a plain binary download.
MEDIA_TYPES = {
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}


def cleaned_file(job_dir: Path) -> Path | None:
    """The sandbox's cleaned output in job_dir, or None. Never follows a name outside job_dir."""
    name = None
    try:
        name = json.loads((job_dir / "disarm.json").read_text(encoding="utf-8")).get("output")
    except (OSError, ValueError, AttributeError):
        pass
    if not (isinstance(name, str) and CLEANED_RE.fullmatch(name)):
        found = sorted(p.name for p in job_dir.glob("cleaned.*") if CLEANED_RE.fullmatch(p.name))
        name = found[0] if len(found) == 1 else None
    if name is None:
        return None
    path = job_dir / name
    return path if path.is_file() and not path.is_symlink() else None


def flattened_file(job_dir: Path) -> Path | None:
    """The optional maximum-safety image-only PDF written by disarm.py (#25)."""
    path = job_dir / "flattened.pdf"
    return path if path.is_file() and not path.is_symlink() else None


def flattened_download_name(original: str | None) -> str:
    """'Invoice.pdf' -> 'Invoice.flattened.pdf'."""
    stem = (original or "").rsplit(".", 1)[0] if original and "." in original else (original or "")
    return f"{stem}.flattened.pdf" if stem else "flattened.pdf"


def download_name(original: str | None, ext: str) -> str:
    """'Invoice.docx' -> 'Invoice.cleaned.docx'. The stored name is already sanitized by intake."""
    stem = (original or "").rsplit(".", 1)[0] if original and "." in original else (original or "")
    return f"{stem}.cleaned.{ext}" if stem else f"cleaned.{ext}"


@router.get("/download/{job_id}")
def download(
    job_id: str,
    flatten: bool = False,
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> FileResponse:
    if not is_job_id(job_id):
        raise ApiError(404)
    row = session.exec(select(ScanRow).where(ScanRow.job_id == job_id)).first()
    if row is None or row.type != ScanType.file.value or not (row.disarm or {}).get("available"):
        raise ApiError(404)
    if datetime.now(timezone.utc) - row.created_at > timedelta(minutes=settings.JOB_TTL_MINUTES):
        raise ApiError(404)

    if flatten:
        path = flattened_file(settings.jobs_dir / job_id)
        if path is None:
            raise ApiError(404)
        return FileResponse(
            path,
            media_type="application/pdf",
            filename=flattened_download_name(row.file_name),
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    path = cleaned_file(settings.jobs_dir / job_id)
    if path is None:
        raise ApiError(404)

    ext = CLEANED_RE.fullmatch(path.name).group(1)
    return FileResponse(
        path,
        media_type=MEDIA_TYPES.get(ext, "application/octet-stream"),
        filename=download_name(row.file_name, ext),  # Content-Disposition: attachment
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )
