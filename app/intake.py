"""Intake: accept an upload and create the job folder (specs.md 8.1, issue #5).

Job folder layout (DATA_DIR/jobs/<job_id>/):
    input       the uploaded bytes, no extension (never opened by the app)
    meta.json   original + display name, claimed extension, size, sha256, lang
The sandbox (uid 1000) later writes evidence.json and cleaned files here.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import unicodedata
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from fastapi import UploadFile

from app.config import Settings
from app.errors import ApiError

SANDBOX_UID = 1000
CHUNK = 1024 * 1024
NAME_MAX = 120


@dataclass
class Job:
    job_id: str
    dir: Path
    original_name: str  # raw name, kept for analyzers (e.g. double extension, RTL override)
    display_name: str  # safe to show in UI, logs and evidence
    claimed_ext: str | None
    size: int
    sha256: str
    lang: str
    created_at: str

    @property
    def input_path(self) -> Path:
        return self.dir / "input"

    def meta(self) -> dict:
        d = asdict(self)
        d.pop("dir")
        return d


JOB_ID_RE = re.compile(r"[0-9a-f]{12}")


def new_job_id() -> str:
    return uuid.uuid4().hex[:12]


def is_job_id(value: str) -> bool:
    """True only for ids new_job_id() can produce, so a job_id is safe to use as a folder name."""
    return JOB_ID_RE.fullmatch(value) is not None


def sanitize_name(raw: str | None) -> str:
    """Display-safe file name: no path parts, no control/format chars (e.g. U+202E), max 120 chars."""
    name = (raw or "").replace("\\", "/").rsplit("/", 1)[-1]
    # Cc = control, Cf = format (bidi overrides, zero-width), Co/Cn = private/unassigned
    name = "".join(ch for ch in name if unicodedata.category(ch) not in {"Cc", "Cf", "Co", "Cn"})
    name = re.sub(r"\s+", " ", name).strip(" .")
    if len(name) > NAME_MAX:
        stem, dot, ext = name.rpartition(".")
        name = (stem[: NAME_MAX - len(ext) - 2] + "…." + ext) if dot and len(ext) <= 10 else name[: NAME_MAX - 1] + "…"
    return name or "unnamed"


def claimed_extension(raw: str | None) -> str | None:
    """Last extension of the display name, lowercase; None when there is none."""
    name = sanitize_name(raw)
    if "." not in name:
        return None
    ext = name.rsplit(".", 1)[1].lower()
    return ext if ext.isalnum() and len(ext) <= 10 else None


def hand_to_sandbox(path: Path) -> None:
    """Let the sandbox user (uid 1000) write into the job folder."""
    if not hasattr(os, "geteuid"):  # Windows dev machine: nothing to do
        return
    if os.geteuid() == 0:
        os.chown(path, SANDBOX_UID, SANDBOX_UID)
        path.chmod(0o750)
    elif os.geteuid() != SANDBOX_UID:
        path.chmod(0o777)  # app is neither root nor uid 1000: open the folder up


async def save_upload(upload: UploadFile, lang: str, settings: Settings) -> Job:
    """Stream the upload to DATA_DIR/jobs/<id>/input. Raises ApiError 400/413."""
    limit = settings.max_upload_bytes
    job_id = new_job_id()
    job_dir = settings.jobs_dir / job_id
    job_dir.mkdir(parents=True, exist_ok=False)

    digest = hashlib.sha256()
    size = 0
    try:
        with open(job_dir / "input", "wb") as out:
            while chunk := await upload.read(CHUNK):
                size += len(chunk)
                if size > limit:
                    raise ApiError(413, "file_too_large", f"The file is larger than {settings.MAX_UPLOAD_MB} MB.")
                digest.update(chunk)
                out.write(chunk)
        if size == 0:
            raise ApiError(400, "empty_file", "The file is empty.")

        job = Job(
            job_id=job_id,
            dir=job_dir,
            original_name=(upload.filename or "")[:255],
            display_name=sanitize_name(upload.filename),
            claimed_ext=claimed_extension(upload.filename),
            size=size,
            sha256=digest.hexdigest(),
            lang=lang,
            created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )
        (job_dir / "meta.json").write_text(json.dumps(job.meta(), ensure_ascii=False, indent=2), encoding="utf-8")
        (job_dir / "input").chmod(0o644)
        hand_to_sandbox(job_dir)
        return job
    except BaseException:
        shutil.rmtree(job_dir, ignore_errors=True)
        raise
    finally:
        await upload.close()


def save_bytes(data: bytes, filename: str | None, lang: str, settings: Settings) -> Job:
    """Same job folder as save_upload, for bytes already in memory (WhatsApp media, #38).

    Raises ApiError 400/413 like save_upload.
    """
    if len(data) > settings.max_upload_bytes:
        raise ApiError(413, "file_too_large", f"The file is larger than {settings.MAX_UPLOAD_MB} MB.")
    if not data:
        raise ApiError(400, "empty_file", "The file is empty.")
    job_id = new_job_id()
    job_dir = settings.jobs_dir / job_id
    job_dir.mkdir(parents=True, exist_ok=False)
    try:
        (job_dir / "input").write_bytes(data)
        job = Job(
            job_id=job_id,
            dir=job_dir,
            original_name=(filename or "")[:255],
            display_name=sanitize_name(filename),
            claimed_ext=claimed_extension(filename),
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            lang=lang,
            created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )
        (job_dir / "meta.json").write_text(json.dumps(job.meta(), ensure_ascii=False, indent=2), encoding="utf-8")
        (job_dir / "input").chmod(0o644)
        hand_to_sandbox(job_dir)
        return job
    except BaseException:
        shutil.rmtree(job_dir, ignore_errors=True)
        raise
