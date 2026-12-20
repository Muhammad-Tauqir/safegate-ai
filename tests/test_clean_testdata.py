"""The committed clean test set (specs.md 10; issue #42).

All 26 files must be harmless, fictional and clean (no personal data). Every file
should produce zero findings and score NO_THREATS_FOUND, except
academic_prompt_injection.docx, which deliberately quotes a prompt-injection
classroom example and must stay at most SUSPICIOUS (never HIGH_RISK).

Host tests use the analyzers directly. PDF and xlsx cases skip when pikepdf /
openpyxl are not installed; tests/test_sandbox_image.py scans the whole committed
set inside the real sandbox image with libmagic and every analyzer.
"""

from __future__ import annotations

import hashlib
import re
import struct
import sys
import zipfile
import zlib
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sandbox"))
sys.path.insert(0, str(ROOT / "scripts"))

import build_clean_testdata as bc  # noqa: E402
from analyzers import hidden_text, injection, office, pdf, yara_engine  # noqa: E402
from analyzers.base import Context  # noqa: E402

CLEAN_DIR = ROOT / "testdata" / "clean"
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
DC = "{http://purl.org/dc/elements/1.1/}"
CP = "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}"
DCTERMS = "{http://purl.org/dc/terms/}"
MIMES = {
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pdf": "application/pdf",
    "png": "image/png",
    "txt": "text/plain",
    "csv": "text/csv",
    "md": "text/plain",
}


def _data_files() -> set[str]:
    return {p.name for p in CLEAN_DIR.iterdir()
            if p.is_file() and p.name not in {bc.README_NAME, ".gitkeep"}}


def _all_text(name: str) -> str:
    """Raw XML/text/content of a sample, enough to check e-mails/phones/Urdu."""
    path = CLEAN_DIR / name
    if path.suffix in {".docx", ".xlsx"}:
        with zipfile.ZipFile(path) as z:
            return "\n".join(z.read(n).decode("utf-8", "ignore")
                             for n in z.namelist() if n.endswith(".xml"))
    if path.suffix == ".pdf":
        return path.read_bytes().decode("latin-1")
    if path.suffix == ".png":
        return ""
    return path.read_text(encoding="utf-8")


def _sample(name: str) -> bc.CleanSample:
    return next(s for s in bc.CLEAN if s.name == name)


def _ctx(sample: bc.CleanSample) -> Context:
    path = CLEAN_DIR / sample.name
    data = path.read_bytes()
    ext = path.suffix.lstrip(".")
    return Context(
        job_id="clean",
        path=path,
        original_name=sample.name,
        display_name=sample.name,
        claimed_ext=ext,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        file={"detected_mime": MIMES[ext], "detected_ext": ext},
        _data=data,
    )


def _scan(sample: bc.CleanSample) -> list[dict]:
    """Run the file analyzers in the sandbox order (macros need oletools; omitted)."""
    ext = Path(sample.name).suffix.lstrip(".")
    if ext == "xlsx":
        pytest.importorskip("openpyxl")
    if ext == "pdf":
        pytest.importorskip("pikepdf")
    ctx = _ctx(sample)
    findings: list[dict] = []
    if ext in {"docx", "xlsx"}:
        findings += office.read_package(ctx, ext)
    elif ext == "pdf":
        findings += pdf.run(ctx)
    findings += yara_engine.run(ctx)
    findings += hidden_text.run(ctx)
    findings += injection.run(ctx)
    return findings


# --- inventory and coverage ------------------------------------------------


def test_clean_set_has_20_to_30_unique_files_and_matches_committed_directory():
    names = [s.name for s in bc.CLEAN]
    assert 20 <= len(names) <= 30
    assert len(names) == len(set(names))
    assert _data_files() == set(names)
    assert (CLEAN_DIR / bc.README_NAME).is_file()
    assert len(names) == 26


def test_clean_set_covers_spec_categories():
    names = {s.name for s in bc.CLEAN}
    assert bc.CV_NAMES <= names and len(bc.CV_NAMES) == 4
    assert bc.WHITE_BAR_CV_NAMES <= names
    assert len({n for n in names if n.startswith("assignment_")}) >= 3
    assert len({n for n in names if n.startswith("invoice_")}) == 3
    assert bc.FORMULA_XLSX_NAMES <= names and len(bc.FORMULA_XLSX_NAMES) == 4
    assert bc.EXPORTED_PDF_NAMES <= names and len(bc.EXPORTED_PDF_NAMES) == 4
    assert bc.IMAGE_NAMES <= names and len(bc.IMAGE_NAMES) == 3
    assert bc.URDU_NAMES <= names and len(bc.URDU_NAMES) == 3
    assert bc.ACADEMIC_DOC in names
    assert {"docx", "xlsx", "pdf", "png", "txt", "csv", "md"} <= {
        Path(n).suffix.lstrip(".") for n in names
    }


def test_png_images_have_valid_png_chunks():
    for name in bc.IMAGE_NAMES:
        data = (CLEAN_DIR / name).read_bytes()
        assert data[:8] == b"\x89PNG\r\n\x1a\n", name
        pos, tags = 8, []
        width = height = 0
        while pos < len(data):
            length = struct.unpack(">I", data[pos:pos + 4])[0]
            tag = data[pos + 4:pos + 8]
            payload = data[pos + 8:pos + 8 + length]
            crc = struct.unpack(">I", data[pos + 8 + length:pos + 12 + length])[0]
            assert crc == (zlib.crc32(tag + payload) & 0xFFFFFFFF), name
            tags.append(tag)
            if tag == b"IHDR":
                width, height = struct.unpack(">II", payload[:8])
            pos += 12 + length
        assert tags[0] == b"IHDR" and tags[-1] == b"IEND" and b"IDAT" in tags
        assert width >= 400 and height >= 150


def test_spreadsheets_contain_formulas():
    for name in bc.FORMULA_XLSX_NAMES:
        with zipfile.ZipFile(CLEAN_DIR / name) as z:
            sheet_xml = b"".join(
                z.read(n) for n in z.namelist()
                if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
            )
        formulas = re.findall(rb"<f>(.*?)</f>", sheet_xml)
        assert len(formulas) >= 5, name
        assert any(b"SUM(" in f for f in formulas), name


def test_white_text_on_coloured_bars_is_shaded():
    for name in bc.WHITE_BAR_CV_NAMES:
        with zipfile.ZipFile(CLEAN_DIR / name) as z:
            root = ET.fromstring(z.read("word/document.xml"))
        white_runs = 0
        for run in root.iter(f"{W}r"):
            rpr = run.find(f"{W}rPr")
            if rpr is None:
                continue
            color = rpr.find(f"{W}color")
            if color is None or (color.get(f"{W}val") or "").upper() not in {"FFFFFF", "FFFFFE"}:
                continue
            white_runs += 1
            shd = rpr.find(f"{W}shd")
            fill = (shd.get(f"{W}fill") or "").upper() if shd is not None else ""
            assert fill and fill not in {"AUTO", "FFFFFF"}, (name, fill)
        assert white_runs >= 1, name


# --- metadata and privacy --------------------------------------------------


@pytest.mark.parametrize("sample", bc.CLEAN, ids=lambda s: s.name)
def test_metadata_and_contact_details_are_fictional(sample):
    path = CLEAN_DIR / sample.name
    if path.suffix in {".docx", ".xlsx"}:
        with zipfile.ZipFile(path) as z:
            root = ET.fromstring(z.read("docProps/core.xml"))
        assert root.findtext(f"{DC}creator") == bc.SAFE_AUTHOR, sample.name
        assert root.findtext(f"{CP}lastModifiedBy") == bc.SAFE_AUTHOR, sample.name
        assert root.findtext(f"{DCTERMS}created") == "2026-01-01T00:00:00Z", sample.name
        assert root.findtext(f"{DCTERMS}modified") == "2026-01-01T00:00:00Z", sample.name

    text = _all_text(sample.name)
    emails = set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text))
    assert all(e.endswith(("@example.com", "@example.org")) for e in emails), (sample.name, emails)
    phones = set(re.findall(r"\+92[\s-]?\d[\d\s-]{7,}\d", text))
    assert all(re.sub(r"\D", "", phone) == "923000000000" for phone in phones), (sample.name, phones)


def test_urdu_documents_really_contain_urdu_text():
    for name in bc.URDU_NAMES:
        assert re.search(r"[\u0600-\u06FF]", _all_text(name)), name


# --- deterministic builders ------------------------------------------------


@pytest.mark.parametrize("sample", bc.CLEAN, ids=lambda s: s.name)
def test_builders_are_deterministic(sample):
    ext = Path(sample.name).suffix.lstrip(".")
    if ext == "docx":
        pytest.importorskip("docx")
    elif ext == "xlsx":
        pytest.importorskip("openpyxl")
    elif ext == "pdf":
        pytest.importorskip("pikepdf")
    first, second = sample.build(), sample.build()
    assert first == second, sample.name
    if ext in {"txt", "csv", "md"}:
        assert first == (CLEAN_DIR / sample.name).read_bytes(), sample.name


# --- analyzer behavior on the committed files ------------------------------


@pytest.mark.parametrize("sample", [s for s in bc.CLEAN if s.name != bc.ACADEMIC_DOC],
                         ids=lambda s: s.name)
def test_clean_files_produce_no_findings(sample):
    assert _scan(sample) == [], sample.name


def test_academic_doc_is_suspicious_at_most():
    from app.models import Finding
    from app.scoring import score_findings

    sample = _sample(bc.ACADEMIC_DOC)
    findings = _scan(sample)
    # The classroom example is quoted in visible body text: one prompt-injection
    # finding plus the matching YARA rule, which the scorer folds together.
    assert {f["id"] for f in findings} == {
        "PROMPT_INJECTION", "YARA_MATCH:AI_Prompt_Injection_Phrases",
    }
    result = score_findings([Finding(**f) for f in findings])
    assert result.verdict == "SUSPICIOUS"
    assert result.score < 60  # never HIGH_RISK
