"""Trusted clean fixtures and their extracted text for Rule Agent validation (#32).

The Rule Agent must prove that a proposed rule matches the missed sample and has
zero matches on the clean set (specs.md 8.15).  File analysis of untrusted uploads
stays in the sandbox, but testdata/clean/ is our own trusted fixture set; this
module reads those files in the app so validation does not need one container per
clean file.

The extraction intentionally mirrors the text the sandbox analyzers expose:

- OOXML (docx/docm/xlsx/xlsm): text from the document XML parts and core props;
- PDF: strings from page content streams via pikepdf;
- plain text/markdown/CSV: UTF-8 text.

Raw bytes are always returned too, so YARA rules are checked against both raw
file content and extracted text, matching sandbox/analyzers/yara_engine.py.
"""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree as ET

from app.config import APP_DIR

DEFAULT_CLEAN_DIR = APP_DIR.parent / "testdata" / "clean"
NON_FIXTURES = frozenset({"README.md", ".gitkeep"})

WORD_EXTS = frozenset({"docx", "docm"})
EXCEL_EXTS = frozenset({"xlsx", "xlsm"})
OOXML_EXTS = WORD_EXTS | EXCEL_EXTS
TEXT_EXTS = frozenset({
    ".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".html", ".htm", ".log", ".py",
})
MAX_TEXT_CHARS = 2_000_000


@dataclass(frozen=True)
class CleanFile:
    """One clean fixture: its name, raw bytes, and extracted text chunks."""

    name: str
    raw: bytes
    texts: tuple[str, ...] = ()


def clean_fixture_paths(clean_dir: Path | str | None = None) -> tuple[Path, ...]:
    """Committed clean fixtures in sorted order, excluding README and dotfiles."""
    root = Path(clean_dir) if clean_dir is not None else DEFAULT_CLEAN_DIR
    if not root.is_dir():
        raise FileNotFoundError(f"clean fixture directory not found: {root}")
    files = tuple(
        sorted(
            p for p in root.iterdir()
            if p.is_file() and p.name not in NON_FIXTURES and not p.name.startswith(".")
        )
    )
    if not files:
        raise ValueError(f"no clean fixture files in {root}")
    return files


def load_clean_files(clean_dir: Path | str | None = None) -> tuple[CleanFile, ...]:
    """Read every clean fixture and extract its text for rule validation."""
    out: list[CleanFile] = []
    for path in clean_fixture_paths(clean_dir):
        raw = path.read_bytes()
        texts = extract_texts(path.name, raw)
        out.append(CleanFile(name=path.name, raw=raw, texts=texts))
    return tuple(out)


def extract_texts(name: str, raw: bytes) -> tuple[str, ...]:
    """Extracted text chunks for a trusted fixture, if its type can be parsed."""
    suffix = Path(name).suffix.lower()
    ext = suffix.lstrip(".")
    if ext in OOXML_EXTS:
        text = _ooxml_text(raw, ext)
    elif suffix == ".pdf":
        text = _pdf_text(raw)
    elif suffix in TEXT_EXTS:
        text = raw.decode("utf-8", "replace")
    else:
        text = ""
    text = text.strip()
    return (text[:MAX_TEXT_CHARS],) if text else ()


# --- OOXML --------------------------------------------------------------------


def _ooxml_text(raw: bytes, ext: str) -> str:
    """Text strings from the main document parts, core properties and headers."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            names = sorted(z.namelist())
            chunks: list[str] = []
            for part in names:
                if not _is_text_part(part, ext):
                    continue
                try:
                    data = z.read(part)
                except (KeyError, OSError, RuntimeError):
                    continue
                if len(data) > 50 * 1024 * 1024:
                    continue
                try:
                    root = ET.fromstring(data)
                except ET.ParseError:
                    continue
                chunks.extend(t.strip() for t in root.itertext() if t and t.strip())
            return " ".join(chunks)
    except (zipfile.BadZipFile, OSError):
        return ""


def _is_text_part(part: str, ext: str) -> bool:
    if ext in WORD_EXTS:
        return (
            part == "word/document.xml"
            or part in {"word/comments.xml", "word/footnotes.xml", "word/endnotes.xml",
                        "docProps/core.xml"}
            or (part.startswith("word/header") or part.startswith("word/footer"))
            and part.endswith(".xml")
        )
    return (
        part == "xl/sharedStrings.xml"
        or part == "docProps/core.xml"
        or (part.startswith("xl/worksheets/") and part.endswith(".xml"))
    )


# --- PDF ----------------------------------------------------------------------


def _pdf_text(raw: bytes) -> str:
    """Visible text strings from page content streams (Tj, ', \" and TJ)."""
    try:
        import pikepdf
    except ImportError:
        return ""
    try:
        with pikepdf.open(io.BytesIO(raw)) as pdf:
            chunks: list[str] = []
            for page in pdf.pages:
                try:
                    instructions = list(pikepdf.parse_content_stream(page))
                except Exception:  # noqa: BLE001 - one bad page must not hide others
                    continue
                for operands, operator in instructions:
                    op = str(operator)
                    if op in {"Tj", "'", '"'} and operands:
                        value = operands[-1]
                        if isinstance(value, pikepdf.String):
                            chunks.append(str(value))
                    elif op == "TJ" and operands and isinstance(operands[0], pikepdf.Array):
                        for item in operands[0]:
                            if isinstance(item, pikepdf.String):
                                chunks.append(str(item))
            return " ".join(c.strip() for c in chunks if c.strip())
    except Exception:  # noqa: BLE001 - encrypted/corrupt fixture has no extracted text
        return ""
