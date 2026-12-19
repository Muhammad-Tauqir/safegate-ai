"""sandbox/analyzers/filetype_check.py (issue #17, specs.md 8.3).

libmagic is not installed on the dev host, so detect_mime is stubbed with the MIME
types libmagic really returns for these files (checked against libmagic 5.x).
tests/test_sandbox_image.py runs the same cases with real libmagic in the image.
"""

from __future__ import annotations

import io
import json
import sys
import zipfile
from pathlib import Path

import pytest

from app.models import Evidence

SANDBOX = Path(__file__).resolve().parent.parent / "sandbox"
sys.path.insert(0, str(SANDBOX))

import analyze  # noqa: E402
from analyzers import filetype_check as ft  # noqa: E402


def ooxml(main_content_type: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml",
                    '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                    '<Default Extension="xml" ContentType="application/xml"/>'
                    f'<Override PartName="/main.xml" ContentType="{main_content_type}"/></Types>')
        zf.writestr("main.xml", "<x/>")
    return buf.getvalue()


DOCX_CT = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
DOCM_CT = "application/vnd.ms-word.document.macroEnabled.main+xml"
XLSX_CT = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
XLSM_CT = "application/vnd.ms-excel.sheet.macroEnabled.main+xml"


def scan(tmp_path: Path, monkeypatch, data: bytes, name: str, mime: str) -> dict:
    monkeypatch.setattr(ft, "detect_mime", lambda path: (mime, "stub"))
    (tmp_path / "input").write_bytes(data)
    claimed = name.rsplit(".", 1)[-1].lower() if "." in name else None
    (tmp_path / "meta.json").write_text(json.dumps({
        "job_id": "a1b2c3d4e5f6", "original_name": name, "display_name": name, "claimed_ext": claimed,
    }), encoding="utf-8")
    ev = analyze.analyze(tmp_path / "input", tmp_path / "evidence.json",
                         analyzers=[("filetype", ft.run)])
    Evidence.model_validate(ev)
    assert ev["checks_run"] == ["filetype"] and ev["errors"] == []
    return ev


def ids(ev: dict) -> list[str]:
    return sorted(f["id"] for f in ev["findings"])


# --- the two "done when" samples (specs.md 10, items 1 and 2) -------------------


def test_text_named_pdf_is_type_mismatch(tmp_path, monkeypatch):
    ev = scan(tmp_path, monkeypatch, b"Quarterly report\nTotal: 100\n", "report.pdf", "text/plain")
    assert ids(ev) == ["TYPE_MISMATCH"]
    assert ev["file"]["detected_mime"] == "text/plain"
    assert ev["file"]["detected_ext"] == "txt"
    f = ev["findings"][0]
    assert f["severity"] == "high" and ".pdf" in f["detail"] and "text/plain" in f["detail"]


def test_pdf_exe_is_double_extension(tmp_path, monkeypatch):
    ev = scan(tmp_path, monkeypatch, b"Invoice text only\n", "invoice.pdf.exe", "text/plain")
    assert "DOUBLE_EXTENSION" in ids(ev)
    # Text named .exe is also a mismatch; it is not a program, so no EXECUTABLE_CONTENT.
    assert ids(ev) == ["DOUBLE_EXTENSION", "TYPE_MISMATCH"]


# --- metadata (F-FA-7) -------------------------------------------------------------


def test_hash_size_and_detected_type_are_filled(tmp_path, monkeypatch):
    import hashlib

    data = b"%PDF-1.4\n%%EOF\n"
    ev = scan(tmp_path, monkeypatch, data, "ok.pdf", "application/pdf")
    assert ids(ev) == []
    assert ev["file"] == {
        "name": "ok.pdf", "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        "claimed_ext": "pdf", "detected_mime": "application/pdf", "detected_ext": "pdf",
    }


# --- type mismatch ---------------------------------------------------------------


@pytest.mark.parametrize("name,mime", [
    ("photo.jpg", "image/jpeg"), ("photo.JPEG", "image/jpeg"), ("notes.txt", "text/plain"),
    ("data.csv", "text/plain"), ("old.doc", "application/msword"), ("old.xls", "application/vnd.ms-excel"),
    ("old.xls", "application/CDFV2"), ("a.zip", "application/zip"), ("page.html", "text/html"),
])
def test_matching_extension_is_quiet(tmp_path, monkeypatch, name, mime):
    assert ids(scan(tmp_path, monkeypatch, b"x", name, mime)) == []


def test_unknown_type_is_not_a_mismatch(tmp_path, monkeypatch):
    ev = scan(tmp_path, monkeypatch, b"\x00\x01\x02", "thing.pdf", "application/octet-stream")
    assert ids(ev) == []
    assert ev["file"]["detected_mime"] == "application/octet-stream"
    assert ev["file"]["detected_ext"] is None


def test_no_extension_is_not_a_mismatch(tmp_path, monkeypatch):
    assert ids(scan(tmp_path, monkeypatch, b"%PDF-1.4", "README", "application/pdf")) == []


def test_mime_parameters_and_case_are_ignored(tmp_path, monkeypatch):
    ev = scan(tmp_path, monkeypatch, b"x", "a.txt", "Text/Plain; charset=us-ascii")
    assert ids(ev) == [] and ev["file"]["detected_mime"] == "text/plain"


# --- OOXML: docx / docm / xlsx / xlsm ---------------------------------------------


@pytest.mark.parametrize("ct,ext", [(DOCX_CT, "docx"), (DOCM_CT, "docm"), (XLSX_CT, "xlsx"), (XLSM_CT, "xlsm")])
@pytest.mark.parametrize("magic_says", ["application/zip", "application/octet-stream",
                                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"])
def test_ooxml_kind_comes_from_content_types(tmp_path, monkeypatch, ct, ext, magic_says):
    ev = scan(tmp_path, monkeypatch, ooxml(ct), f"file.{ext}", magic_says)
    assert ev["file"]["detected_ext"] == ext
    assert ids(ev) == []


def test_macro_document_named_docx_is_mismatch(tmp_path, monkeypatch):
    ev = scan(tmp_path, monkeypatch, ooxml(DOCM_CT), "letter.docx", "application/zip")
    assert ids(ev) == ["TYPE_MISMATCH"]
    assert ev["file"]["detected_mime"] == "application/vnd.ms-word.document.macroenabled.12"


def test_macro_workbook_named_xlsx_is_mismatch(tmp_path, monkeypatch):
    ev = scan(tmp_path, monkeypatch, ooxml(XLSM_CT), "budget.xlsx", "application/zip")
    assert ids(ev) == ["TYPE_MISMATCH"]


def test_plain_zip_named_docx_is_mismatch(tmp_path, monkeypatch):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.txt", "hi")
    ev = scan(tmp_path, monkeypatch, buf.getvalue(), "report.docx", "application/zip")
    assert ids(ev) == ["TYPE_MISMATCH"] and ev["file"]["detected_ext"] == "zip"


def test_broken_zip_keeps_libmagic_answer(tmp_path, monkeypatch):
    ev = scan(tmp_path, monkeypatch, b"PK\x03\x04 not really a zip", "a.zip", "application/zip")
    assert ids(ev) == [] and ev["file"]["detected_ext"] == "zip"


def test_huge_content_types_is_read_with_a_cap(tmp_path, monkeypatch):
    padding = "<!--" + "a" * (ft.CONTENT_TYPES_MAX * 2) + "-->"
    ev = scan(tmp_path, monkeypatch, _padded(padding), "x.docx", "application/zip")
    # The main part comes after the cap, so the file stays a plain zip.
    assert ev["file"]["detected_ext"] == "zip"


def _padded(padding: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", f'<Types>{padding}<Override ContentType="{DOCX_CT}"/></Types>')
    return buf.getvalue()


# --- executable content -----------------------------------------------------------


@pytest.mark.parametrize("name,mime", [
    ("setup.exe", "application/x-dosexec"),
    ("photo.jpg", "application/x-dosexec"),
    ("run.sh", "text/x-shellscript"),
    ("notes.txt", "text/x-shellscript"),
    ("tool", "application/x-executable"),
    ("go.bat", "text/x-msdos-batch"),
])
def test_programs_are_executable_content(tmp_path, monkeypatch, name, mime):
    ev = scan(tmp_path, monkeypatch, b"MZ", name, mime)
    assert "EXECUTABLE_CONTENT" in ids(ev)
    assert next(f for f in ev["findings"] if f["id"] == "EXECUTABLE_CONTENT")["severity"] == "critical"


def test_exe_named_jpg_is_mismatch_and_executable(tmp_path, monkeypatch):
    ev = scan(tmp_path, monkeypatch, b"MZ", "photo.jpg", "application/x-dosexec")
    assert ids(ev) == ["EXECUTABLE_CONTENT", "TYPE_MISMATCH"]


def test_real_exe_named_exe_is_executable_only(tmp_path, monkeypatch):
    ev = scan(tmp_path, monkeypatch, b"MZ", "setup.exe", "application/x-dosexec")
    assert ids(ev) == ["EXECUTABLE_CONTENT"]


# --- double extension -------------------------------------------------------------


@pytest.mark.parametrize("name", [
    "invoice.pdf.exe", "INVOICE.PDF.EXE", "cv.docx.scr", "photo.jpg.js", "a.xls.vbs",
    "a.pdf .exe", "a.pdf.exe.", "a.pdf.exe  ", "a.png.lnk", "a.doc.hta", "a.pdf.bat", "a.pdf.cmd",
    "dir\\invoice.pdf.exe", "invoice.pdf\u200b.exe",
])
def test_double_extension_names(tmp_path, monkeypatch, name):
    assert "DOUBLE_EXTENSION" in ids(scan(tmp_path, monkeypatch, b"x", name, "text/plain"))


@pytest.mark.parametrize("name", [
    "invoice.pdf", "archive.tar.gz", "report.final.pdf", "my.exe.pdf", "setup.exe", "v1.2.exe", "pdf.exe",
])
def test_single_or_harmless_extensions(tmp_path, monkeypatch, name):
    assert "DOUBLE_EXTENSION" not in ids(scan(tmp_path, monkeypatch, b"x", name, "text/plain"))


def test_rtl_override_name_is_checked_without_the_override(tmp_path, monkeypatch):
    # "invoice\u202efdp.exe" shows as invoiceexe.pdf; the real extension is exe.
    ev = scan(tmp_path, monkeypatch, b"MZ", "invoice\u202efdp.exe", "application/x-dosexec")
    assert ids(ev) == ["EXECUTABLE_CONTENT"]


# --- wiring --------------------------------------------------------------------------


def test_registered_first_and_loads_without_libmagic():
    loaded, findings, errors = analyze.load_analyzers()
    assert loaded[0][0] == "filetype" and findings == [] and errors == []


def test_missing_libmagic_becomes_parse_error(tmp_path, monkeypatch):
    def boom(path):
        raise ImportError("failed to find libmagic")

    monkeypatch.setattr(ft, "detect_mime", boom)
    (tmp_path / "input").write_bytes(b"x")
    ev = analyze.analyze(tmp_path / "input", tmp_path / "evidence.json", analyzers=[("filetype", ft.run)])
    assert [f["id"] for f in ev["findings"]] == ["PARSE_ERROR"]
    assert ev["checks_run"] == []
