"""Office analyzer: macros, external links, text extraction (specs.md 8.5; issue #19).

Runs only when the filetype check detected an Office type (ctx.file["detected_ext"]).

Findings:
  VBA_MACRO_PRESENT       the file carries VBA macros (olevba)
  VBA_AUTOEXEC            a macro runs on open (AutoOpen, Document_Open, Workbook_Open…)
  VBA_SUSPICIOUS_KEYWORD  a macro uses Shell, CreateObject, URLDownloadToFile… (keywords in detail)
  OFFICE_EXTERNAL_LINK    a relationship that fetches something when the file opens
                          (remote template, linked OLE object/image, frame, subdocument,
                          external workbook link). Ordinary hyperlinks are not flagged.

For OOXML (docx/docm/xlsx/xlsm/pptx) it also reads the package in memory, never on disk
(the root is read-only, /tmp is 64 MB), and leaves for later checks in ctx.shared:
text_parts, runs (with colour/size/hidden formatting), comments and metadata (see base.py).
XML is parsed directly, so .docm works and text boxes, headers and footers are included.
Legacy .doc/.xls: macro check only.
"""

from __future__ import annotations

import io
import posixpath
import re
import zipfile
from xml.etree import ElementTree as ET

from analyzers.base import TEXT_MAX_CHARS, Context, finding

OLE_EXTS = {"doc", "dot", "xls", "xlt", "ppt", "pot"}
OOXML_EXTS = {"docx", "docm", "xlsx", "xlsm", "pptx", "pptm"}
UNCOMPRESSED_MAX = 200 * 1024 * 1024  # zip bomb guard for the whole package
PART_MAX = 50 * 1024 * 1024  # one XML part
CELLS_MAX = 200_000
KEYWORDS_MAX = 8

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
REL_NS = "{http://schemas.openxmlformats.org/package/2006/relationships}"
# Relationship types (last path segment) that load content when the file opens.
FETCHING_RELS = {"attachedTemplate", "oleObject", "image", "frame", "subDocument", "externalLink",
                 "externalLinkPath", "package"}
WORD_TEXT_PARTS = re.compile(r"word/(document|header\d*|footer\d*|footnotes|endnotes)\.xml")
CORE_FIELDS = {
    "{http://purl.org/dc/elements/1.1/}creator": "author",
    "{http://purl.org/dc/elements/1.1/}title": "title",
    "{http://purl.org/dc/elements/1.1/}subject": "subject",
    "{http://purl.org/dc/elements/1.1/}description": "comments",
    "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}keywords": "keywords",
    "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}category": "category",
    "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}lastModifiedBy": "last modified by",
}


def run(ctx: Context) -> list[dict]:
    ext = (ctx.file or {}).get("detected_ext")
    if ext not in OLE_EXTS | OOXML_EXTS:
        return []
    findings = macro_findings(ctx)
    if ext in OOXML_EXTS:
        findings += read_package(ctx, ext)
    return findings


# --- macros (olevba) ---------------------------------------------------------


def macro_findings(ctx: Context) -> list[dict]:
    from oletools.olevba import VBA_Parser

    vba = VBA_Parser(ctx.display_name or "input", data=ctx.read_bytes())
    try:
        if not vba.detect_vba_macros():
            return []
        autoexec: list[str] = []
        suspicious: list[str] = []
        for kind, keyword, _description in vba.analyze_macros():
            if kind == "AutoExec" and keyword not in autoexec:
                autoexec.append(keyword)
            elif kind == "Suspicious" and keyword not in suspicious:
                suspicious.append(keyword)
    finally:
        vba.close()

    out = [finding("VBA_MACRO_PRESENT", "The document contains VBA macros.", location="VBA project")]
    if autoexec:
        out.append(finding("VBA_AUTOEXEC", "Runs automatically: " + ", ".join(autoexec[:KEYWORDS_MAX]),
                           location="VBA project"))
    if suspicious:
        out.append(finding("VBA_SUSPICIOUS_KEYWORD", "Risky commands: " + ", ".join(suspicious[:KEYWORDS_MAX]),
                           location="VBA project"))
    return out


# --- OOXML package -----------------------------------------------------------


def _open_zip(ctx: Context) -> zipfile.ZipFile:
    z = zipfile.ZipFile(io.BytesIO(ctx.read_bytes()))
    if sum(i.file_size for i in z.infolist()) > UNCOMPRESSED_MAX:
        raise ValueError("package expands to more than 200 MB (possible zip bomb)")
    return z


def _xml(z: zipfile.ZipFile, name: str) -> ET.Element | None:
    info = z.getinfo(name)
    if info.file_size > PART_MAX:
        raise ValueError(f"{name} is larger than 50 MB")
    return ET.fromstring(z.read(info))


def read_package(ctx: Context, ext: str) -> list[dict]:
    with _open_zip(ctx) as z:
        names = z.namelist()
        findings = external_links(z, names)
        ctx.shared["metadata"] = metadata(z, names)
        if ext in {"docx", "docm"}:
            runs, parts = word_text(z, names)
            ctx.shared["runs"] = runs
            ctx.shared["comments"] = word_comments(z, names)
        elif ext in {"xlsx", "xlsm"}:
            parts = sheet_text(ctx)
        else:
            parts = []
        ctx.shared["text_parts"] = _cap(parts)
    return findings


def external_links(z: zipfile.ZipFile, names: list[str]) -> list[dict]:
    out = []
    for name in names:
        if not name.endswith(".rels"):
            continue
        root = _xml(z, name)
        for rel in root.iter(f"{REL_NS}Relationship"):
            if rel.get("TargetMode") != "External":
                continue
            kind = posixpath.basename(rel.get("Type", ""))
            if kind not in FETCHING_RELS:
                continue  # hyperlink and friends: clicking is the user's choice
            out.append(finding("OFFICE_EXTERNAL_LINK", f"Loads content from outside the file ({kind}).",
                               location=name, snippet=rel.get("Target", "")))
    return out


def metadata(z: zipfile.ZipFile, names: list[str]) -> list[tuple[str, str]]:
    if "docProps/core.xml" not in names:
        return []
    root = _xml(z, "docProps/core.xml")
    return [(CORE_FIELDS[el.tag], el.text.strip()) for el in root
            if el.tag in CORE_FIELDS and el.text and el.text.strip()]


def _run_props(r: ET.Element) -> dict:
    rpr = r.find(f"{W}rPr")
    props = {"color": None, "size_pt": None, "vanish": False, "shaded": False}
    if rpr is None:
        return props
    color = rpr.find(f"{W}color")
    if color is not None:
        props["color"] = (color.get(f"{W}val") or "").upper()
    sz = rpr.find(f"{W}sz")
    if sz is not None and (sz.get(f"{W}val") or "").isdigit():
        props["size_pt"] = int(sz.get(f"{W}val")) / 2  # half-points
    vanish = rpr.find(f"{W}vanish")
    if vanish is not None and vanish.get(f"{W}val", "true") not in {"0", "false", "off"}:
        props["vanish"] = True
    shd, hl = rpr.find(f"{W}shd"), rpr.find(f"{W}highlight")
    fill = (shd.get(f"{W}fill") or "").upper() if shd is not None else ""
    if (fill and fill not in {"AUTO", "FFFFFF"}) or (hl is not None and hl.get(f"{W}val") not in {None, "none", "white"}):
        props["shaded"] = True
    return props


def word_text(z: zipfile.ZipFile, names: list[str]) -> tuple[list, list]:
    """Runs (with formatting) and paragraph text from body, text boxes, headers, footers, notes."""
    runs: list[tuple[str, str, dict]] = []
    parts: list[tuple[str, str]] = []
    for name in sorted(n for n in names if WORD_TEXT_PARTS.fullmatch(n)):
        root = _xml(z, name)
        for i, p in enumerate(root.iter(f"{W}p"), 1):
            loc = f"{name}, paragraph {i}"
            texts = []
            for r in p.findall(f"{W}r") + p.findall(f"{W}hyperlink/{W}r"):
                # direct w:t only: a text box inside this run is its own w:p, read separately
                t = "".join(x.text or "" for x in r.findall(f"{W}t"))
                if t:
                    runs.append((loc, t, _run_props(r)))
                    texts.append(t)
            if texts:
                parts.append((loc, "".join(texts)))
    return runs, parts


def word_comments(z: zipfile.ZipFile, names: list[str]) -> list[tuple[str, str]]:
    if "word/comments.xml" not in names:
        return []
    root = _xml(z, "word/comments.xml")
    out = []
    for i, c in enumerate(root.iter(f"{W}comment"), 1):
        text = " ".join("".join(x.text or "" for x in p.iter(f"{W}t")) for p in c.iter(f"{W}p")).strip()
        out.append((f"word/comments.xml, comment {i}", text))
    return out


def sheet_text(ctx: Context) -> list[tuple[str, str]]:
    import openpyxl

    wb = openpyxl.load_workbook(io.BytesIO(ctx.read_bytes()), read_only=True, data_only=True)
    parts, cells = [], 0
    try:
        for ws in wb.worksheets:  # includes hidden and very hidden sheets
            state = "" if ws.sheet_state == "visible" else f" ({ws.sheet_state})"
            for row in ws.iter_rows(values_only=True):
                values = [str(v) for v in row if v is not None and str(v).strip()]
                cells += len(row)
                if values:
                    parts.append((f"sheet '{ws.title}'{state}", " ".join(values)))
                if cells > CELLS_MAX:
                    return parts
    finally:
        wb.close()
    return parts


def _cap(parts: list[tuple[str, str]]) -> list[tuple[str, str]]:
    out, used = [], 0
    for loc, text in parts:
        if used >= TEXT_MAX_CHARS:
            break
        out.append((loc, text[: TEXT_MAX_CHARS - used]))
        used += len(text)
    return out
