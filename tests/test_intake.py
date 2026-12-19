import hashlib
import json
import re

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.intake import claimed_extension, sanitize_name
from app.main import create_app

MB = 1024 * 1024


@pytest.fixture
def ctx(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("MAX_UPLOAD_MB", "10")
    get_settings.cache_clear()
    yield TestClient(create_app(), raise_server_exceptions=False), tmp_path / "jobs"
    get_settings.cache_clear()


def job_dirs(jobs):
    return list(jobs.iterdir()) if jobs.exists() else []


def test_normal_upload_creates_job_folder(ctx):
    client, jobs = ctx
    data = b"%PDF-1.4 hello"
    resp = client.post("/api/scan/file", files={"file": ("Invoice.pdf", data)}, data={"lang": "ur"})
    assert resp.status_code == 200, resp.text
    job_id = resp.json()["job_id"]
    assert re.fullmatch(r"[0-9a-f]{12}", job_id)

    job = jobs / job_id
    assert sorted(p.name for p in job.iterdir()) == ["evidence.json", "input", "meta.json"]  # no original extension on disk
    assert (job / "input").read_bytes() == data
    meta = json.loads((job / "meta.json").read_text(encoding="utf-8"))
    assert meta["display_name"] == "Invoice.pdf"
    assert meta["claimed_ext"] == "pdf"
    assert meta["size"] == len(data)
    assert meta["sha256"] == hashlib.sha256(data).hexdigest()
    assert meta["lang"] == "ur"


def test_11mb_file_returns_413_and_leaves_nothing(ctx):
    client, jobs = ctx
    resp = client.post("/api/scan/file", files={"file": ("big.pdf", b"a" * (11 * MB))})
    assert resp.status_code == 413
    assert resp.json()["error"] == "file_too_large"
    assert job_dirs(jobs) == []


def test_exactly_10mb_is_accepted(ctx):
    client, _ = ctx
    resp = client.post("/api/scan/file", files={"file": ("ok.bin", b"a" * (10 * MB))})
    assert resp.status_code == 200


def test_empty_file_is_400_and_leaves_nothing(ctx):
    client, jobs = ctx
    resp = client.post("/api/scan/file", files={"file": ("empty.docx", b"")})
    assert resp.status_code == 400
    assert resp.json()["error"] == "empty_file"
    assert job_dirs(jobs) == []


def test_missing_file_is_400(ctx):
    client, _ = ctx
    resp = client.post("/api/scan/file", data={"lang": "en"})
    assert resp.status_code == 400
    assert resp.json()["error"] == "bad_request"


def test_bad_language_is_400(ctx):
    client, jobs = ctx
    resp = client.post("/api/scan/file", files={"file": ("a.txt", b"x")}, data={"lang": "fr"})
    assert resp.status_code == 400
    assert resp.json()["error"] == "bad_language"
    assert job_dirs(jobs) == []


def test_raw_name_kept_for_analyzers(ctx):
    client, jobs = ctx
    rtlo = "invoice\u202efdp.exe"  # shows as "invoiceexe.pdf" in many UIs
    resp = client.post("/api/scan/file", files={"file": (rtlo, b"MZ")})
    meta = json.loads((jobs / resp.json()["job_id"] / "meta.json").read_text(encoding="utf-8"))
    assert meta["original_name"] == rtlo
    assert meta["display_name"] == "invoicefdp.exe"
    assert meta["claimed_ext"] == "exe"


@pytest.mark.parametrize("raw,expected", [
    ("../../etc/passwd", "passwd"),
    ("C:\\Users\\me\\report.docx", "report.docx"),
    ("evil\u202egpj.exe", "evilgpj.exe"),
    ("zero\u200bwidth.pdf", "zerowidth.pdf"),
    ("tab\tand\nnewline.pdf", "tabandnewline.pdf"),
    ("   ...  ", "unnamed"),
    ("", "unnamed"),
    (None, "unnamed"),
    ("فاتورة.pdf", "فاتورة.pdf"),
])
def test_sanitize_name(raw, expected):
    assert sanitize_name(raw) == expected


def test_sanitize_long_name_keeps_extension():
    name = sanitize_name("a" * 500 + ".docx")
    assert len(name) <= 120
    assert name.endswith(".docx")


@pytest.mark.parametrize("raw,ext", [
    ("Invoice.PDF", "pdf"),
    ("photo.jpg.exe", "exe"),
    ("README", None),
    ("weird.a b", None),
])
def test_claimed_extension(raw, ext):
    assert claimed_extension(raw) == ext


def test_streaming_cap_without_content_length(tmp_path):
    # Clients may send chunked uploads with no Content-Length; the stream itself must be capped.
    import asyncio
    import io

    from fastapi import UploadFile

    from app.config import Settings
    from app.errors import ApiError
    from app.intake import save_upload

    settings = Settings(DATA_DIR=tmp_path, MAX_UPLOAD_MB=1)
    upload = UploadFile(io.BytesIO(b"a" * (2 * MB)), filename="big.pdf")
    with pytest.raises(ApiError) as err:
        asyncio.run(save_upload(upload, "en", settings))
    assert err.value.status == 413
    assert job_dirs(tmp_path / "jobs") == []
