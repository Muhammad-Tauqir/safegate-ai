"""Sandbox disarm engine: write a cleaned copy of one file (specs.md 8.13; issue #22).

    python -I /app/disarm.py /job/input /job

Writes <output_dir>/cleaned.<ext> and <output_dir>/disarm.json
({"removed": [...], "output": "cleaned.docx"}). The orchestrator then re-scans the
cleaned copy and offers it only if the re-scan has no high/critical findings.

Office (docx/docm/xlsx/xlsm/pptx/pptm), worked on in memory with zip + XML only:
  - delete vbaProject.bin, vbaData.xml, VBA signatures and activeX/ parts, their
    relationships and content-type overrides; macroEnabled -> standard content type
  - delete external relationships that fetch content on open (remote template, linked
    object/image, frame...) and the elements that point at them; hyperlinks stay
  - delete comments (comments.xml and friends) and the comment marks in the text
  - delete hidden/white/tiny runs, using the same rules as the hidden text analyzer
    (direct formatting and styles)
  - empty hidden spreadsheet sheets whose text holds an instruction to AI tools
  - delete zero-width / bidi control characters from text
  - clear document properties that hold an instruction to AI tools or a link
The package is checked for zip bombs before anything is read: file count, size of each
part and total size, measured on the bytes actually read, not the zip headers.

PDF (pikepdf): delete /OpenAction, /AA (document, pages, annotations, form fields),
/Names/JavaScript, /Names/EmbeddedFiles, file attachment annotations, XFA, and
annotation/field actions that run JavaScript or launch programs; then drop
unreferenced resources. Also writes flattened.pdf (pdftoppm -> JPEG pages -> img2pdf
image-only PDF, max 50 pages, #25) for the maximum-safety download option.

Exit codes: 0 cleaned copy written, 1 failed, 2 bad arguments,
3 type not supported.
"""

from __future__ import annotations

import io
import json
import os
import posixpath
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

# python -I does not put the script's folder on sys.path; /app is root-owned, so this is safe.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from analyzers.hidden_text import INVISIBLE, URL_RE, _hidden_kind  # noqa: E402
from analyzers.injection import find_injections  # noqa: E402
from analyzers.office import CORE_FIELDS, FETCHING_RELS, REL_NS, W, Styles, _run_props  # noqa: E402

INPUT_MAX = 50 * 1024 * 1024
FILES_MAX = 2000
PART_MAX = 50 * 1024 * 1024
TOTAL_MAX = 200 * 1024 * 1024

CT_NS = "{http://schemas.openxmlformats.org/package/2006/content-types}"
R_NS = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
MAIN_TYPES = {  # main part content type -> (standard content type, output extension)
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml": (None, "docx"),
    "application/vnd.ms-word.document.macroEnabled.main+xml":
        ("application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml", "docx"),
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml": (None, "xlsx"),
    "application/vnd.ms-excel.sheet.macroEnabled.main+xml":
        ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml", "xlsx"),
    "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml": (None, "pptx"),
    "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml":
        ("application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml", "pptx"),
}
MACRO_PART = re.compile(r"(^|/)(vbaProject\.bin|vbaData\.xml|vbaProjectSignature[^/]*\.bin)$", re.IGNORECASE)
ACTIVEX_PART = re.compile(r"(^|/)activeX/", re.IGNORECASE)
COMMENT_PART = re.compile(
    r"^(word/comments(Extended|Ids|Extensible)?\.xml|xl/comments\d*\.xml|xl/threadedComments/[^/]+"
    r"|ppt/comments/[^/]+)$", re.IGNORECASE)
WORD_TEXT_PART = re.compile(r"word/(document|header\d*|footer\d*|footnotes|endnotes)\.xml")
COMMENT_MARKS = {f"{W}commentRangeStart", f"{W}commentRangeEnd", f"{W}commentReference"}
RUN_KEEP = {f"{W}drawing", f"{W}pict", f"{W}object"}  # a hidden run with a picture keeps the picture
X = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
SHEET_TEXT_PART = re.compile(r"xl/(sharedStrings|worksheets/sheet\d+)\.xml")

LABEL_MACROS = "VBA macros"
LABEL_ACTIVEX = "ActiveX controls"
LABEL_EXTERNAL = "external links"
LABEL_COMMENTS = "comments"
LABEL_HIDDEN = "hidden text"
LABEL_INVISIBLE = "invisible characters"
LABEL_METADATA = "document properties"
LABEL_HIDDEN_SHEET = "hidden sheet text"
LABEL_PDF_JS = "JavaScript"
LABEL_PDF_AUTO = "automatic actions"
LABEL_PDF_LAUNCH = "program launch actions"
LABEL_PDF_FILES = "embedded files"


class Unsupported(Exception):
    """Not a file type this engine rebuilds."""


class ZipBomb(ValueError):
    pass


# --- reading the package -----------------------------------------------------


def read_package(data: bytes) -> dict[str, bytes]:
    """Every part of the zip, in order, with zip bomb limits on what is really read."""
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise Unsupported("not a zip package") from exc
    with z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        if len(infos) > FILES_MAX:
            raise ZipBomb(f"more than {FILES_MAX} parts")
        parts: dict[str, bytes] = {}
        total = 0
        for info in infos:
            if info.filename in parts:
                raise ValueError(f"duplicate part {info.filename!r}")
            with z.open(info) as fh:
                body = fh.read(PART_MAX + 1)  # headers can lie: count real bytes
            if len(body) > PART_MAX:
                raise ZipBomb(f"{info.filename} expands to more than {PART_MAX // 2**20} MB")
            total += len(body)
            if total > TOTAL_MAX:
                raise ZipBomb(f"package expands to more than {TOTAL_MAX // 2**20} MB")
            parts[info.filename] = body
    return parts


def write_package(parts: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    order = ["[Content_Types].xml"] + [n for n in parts if n != "[Content_Types].xml"]
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name in order:
            if name in parts:
                z.writestr(name, parts[name])
    return buf.getvalue()


# --- XML that keeps its namespace prefixes ------------------------------------
# Word refuses a part whose mc:Ignorable names a prefix that is not declared, and
# ElementTree renames prefixes and drops unused declarations. So: parse recording the
# root's declarations, register them, and put back any the serializer dropped.

_DECL_RE = re.compile(r'\sxmlns(?::([\w.-]+))?="([^"]*)"')


def parse(body: bytes) -> tuple[ET.Element, list[tuple[str, str]]]:
    decls: list[tuple[str, str]] = []
    root = None
    depth = 0
    for event, item in ET.iterparse(io.BytesIO(body), events=("start-ns", "start")):
        if event == "start-ns" and depth == 0:
            decls.append(item)
        elif event == "start":
            if depth == 0:
                root = item
            depth = 1
    # iterparse built the full tree as it went; root holds it
    for prefix, uri in decls:
        if prefix and not re.fullmatch(r"ns\d+", prefix):
            try:
                ET.register_namespace(prefix, uri)
            except ValueError:
                pass
    return root, decls


def serialize(root: ET.Element, decls: list[tuple[str, str]]) -> bytes:
    default = next((uri for prefix, uri in decls if not prefix), None)
    if default:
        text = _with_default(root, default)
    else:
        text = ET.tostring(root, encoding="unicode")
    head_end = text.index(">")
    head = text[:head_end]
    have = {(m.group(1) or "") for m in _DECL_RE.finditer(head)}
    missing = "".join(f' xmlns:{p}="{u}"' for p, u in decls if p and p not in have)
    if missing:
        insert = head_end - 1 if head.endswith("/") else head_end
        text = text[:insert] + missing + text[insert:]
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n' + text).encode("utf-8")


_TMP = "sgdefault0"  # never a real Office prefix


def _with_default(root: ET.Element, default: str) -> str:
    """Serialize with `default` as the default namespace.

    ElementTree's own default_namespace option rejects unprefixed attributes, which every
    Office part has, so write a temporary prefix and turn it back into the default."""
    old = ET._namespace_map.get(default)
    ET._namespace_map[default] = _TMP
    try:
        text = ET.tostring(root, encoding="unicode")
    finally:
        if old is None:
            del ET._namespace_map[default]
        else:
            ET._namespace_map[default] = old
    text = text.replace(f"<{_TMP}:", "<").replace(f"</{_TMP}:", "</")
    return text.replace(f"xmlns:{_TMP}=", "xmlns=")


# --- the steps ---------------------------------------------------------------


def _rels_source(rels_name: str) -> str:
    """'word/_rels/document.xml.rels' -> 'word/document.xml'; '_rels/.rels' -> ''."""
    folder, base = posixpath.split(rels_name)
    return posixpath.join(posixpath.dirname(folder), base[: -len(".rels")]) if base != ".rels" else ""


def _resolve(source: str, target: str) -> str:
    if target.startswith("/"):
        return target.lstrip("/")
    return posixpath.normpath(posixpath.join(posixpath.dirname(source), target))


class Cleaner:
    def __init__(self, parts: dict[str, bytes]):
        self.parts = parts
        self.removed: list[str] = []
        self.trees: dict[str, tuple[ET.Element, list]] = {}
        self.dirty: set[str] = set()

    def note(self, label: str) -> None:
        if label not in self.removed:
            self.removed.append(label)

    def tree(self, name: str) -> ET.Element:
        if name not in self.trees:
            self.trees[name] = parse(self.parts[name])
        return self.trees[name][0]

    def flush(self) -> None:
        for name in self.dirty:
            if name in self.parts:
                root, decls = self.trees[name]
                self.parts[name] = serialize(root, decls)

    # parts --------------------------------------------------------------

    def drop_parts(self) -> set[str]:
        gone = set()
        for name in list(self.parts):
            if MACRO_PART.search(name):
                self.note(LABEL_MACROS)
            elif ACTIVEX_PART.search(name):
                self.note(LABEL_ACTIVEX)
            elif COMMENT_PART.match(name):
                self.note(LABEL_COMMENTS)
            else:
                continue
            gone.add(name)
            del self.parts[name]
            rels = posixpath.join(posixpath.dirname(name), "_rels", posixpath.basename(name) + ".rels")
            if self.parts.pop(rels, None) is not None:
                gone.add(rels)
        return gone

    def fix_rels(self, gone: set[str]) -> dict[str, set[str]]:
        """Drop relationships to deleted parts and fetching external ones.

        Returns {source part: relationship ids removed}, to clear the references."""
        dropped: dict[str, set[str]] = {}
        for name in [n for n in self.parts if n.endswith(".rels")]:
            root = self.tree(name)
            source = _rels_source(name)
            for rel in list(root):
                if rel.tag != f"{REL_NS}Relationship":
                    continue
                target = rel.get("Target", "")
                if rel.get("TargetMode") == "External":
                    if posixpath.basename(rel.get("Type", "")) not in FETCHING_RELS:
                        continue  # hyperlinks: clicking is the user's choice
                    self.note(LABEL_EXTERNAL)
                elif _resolve(source, target) not in gone:
                    continue
                root.remove(rel)
                self.dirty.add(name)
                dropped.setdefault(source, set()).add(rel.get("Id", ""))
        return dropped

    def clear_references(self, dropped: dict[str, set[str]]) -> None:
        """r:id pointing at a removed relationship -> remove the element; r:link -> the attribute."""
        for source, ids in dropped.items():
            if source not in self.parts or not source.endswith(".xml"):
                continue
            root = self.tree(source)
            parents = {c: p for p in root.iter() for c in p}
            changed = False
            for el in list(root.iter()):
                for attr, value in list(el.attrib.items()):
                    if not attr.startswith(R_NS) or value not in ids:
                        continue
                    changed = True
                    if attr == f"{R_NS}link":
                        del el.attrib[attr]
                    elif el in parents:
                        parents[el].remove(el)
                        break
            if changed:
                self.dirty.add(source)

    def fix_content_types(self, gone: set[str]) -> str:
        """Remove overrides of deleted parts, make the main part standard. Returns the output ext."""
        name = "[Content_Types].xml"
        if name not in self.parts:
            raise Unsupported("no [Content_Types].xml")
        root = self.tree(name)
        ext = None
        for el in list(root):
            if el.tag != f"{CT_NS}Override":
                continue
            part = (el.get("PartName") or "").lstrip("/")
            if part in gone:
                root.remove(el)
                continue
            ctype = el.get("ContentType", "")
            if ctype in MAIN_TYPES:
                standard, ext = MAIN_TYPES[ctype]
                if standard:
                    el.set("ContentType", standard)
                    self.note(LABEL_MACROS)
        if ext is None:
            raise Unsupported("not a Word, Excel or PowerPoint document")
        self.dirty.add(name)
        return ext

    # text ---------------------------------------------------------------

    def clean_word_text(self) -> None:
        styles = Styles(self.tree("word/styles.xml")) if "word/styles.xml" in self.parts else Styles()
        for name in [n for n in self.parts if WORD_TEXT_PART.fullmatch(n)]:
            root = self.tree(name)
            parents = {c: p for p in root.iter() for c in p}
            para: dict = {}  # run -> its paragraph's style formatting (inner text-box paragraphs win)
            for p in root.iter(f"{W}p"):
                props = styles.para_props(p)
                for r in p.iter(f"{W}r"):
                    para[r] = props
            changed = False
            for el in list(root.iter()):
                if el.tag in COMMENT_MARKS:
                    parents[el].remove(el)
                    changed = True
                    self.note(LABEL_COMMENTS)
                elif el.tag == f"{W}r" and self._hide_run(el, parents, styles, para.get(el)):
                    changed = True
                    self.note(LABEL_HIDDEN)
            if self._strip_invisible(root, f"{W}t"):
                changed = True
            if changed:
                self.dirty.add(name)

    def _hide_run(self, r: ET.Element, parents: dict, styles: Styles, para: dict | None) -> bool:
        texts = r.findall(f"{W}t")
        if not any((t.text or "").strip() for t in texts) or not _hidden_kind(_run_props(r, styles, para)):
            return False
        if any(c.tag in RUN_KEEP for c in r):
            for t in texts:
                r.remove(t)
        elif r in parents:
            parents[r].remove(r)
        return True

    def clean_sheet_text(self) -> None:
        main = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}t"
        for name in [n for n in self.parts if SHEET_TEXT_PART.fullmatch(n)]:
            if b"\xe2\x80" not in self.parts[name] and b"\xe2\x81" not in self.parts[name] \
                    and b"\xef\xbb\xbf" not in self.parts[name][3:]:
                continue  # no U+2000-U+206F or U+FEFF bytes: skip the parse
            if self._strip_invisible(self.tree(name), main):
                self.dirty.add(name)

    def clear_hidden_sheets(self) -> None:
        """Empty hidden / very hidden sheets whose text holds an instruction to AI tools.

        Hidden sheets that only hold lookup data are kept: formulas may depend on them."""
        wb = "xl/workbook.xml"
        if wb not in self.parts:
            return
        hidden = [(s.get(f"{R_NS}id"), s.get("name") or "") for s in self.tree(wb).iter(f"{X}sheet")
                  if s.get("state") in {"hidden", "veryHidden"}]
        if not hidden:
            return
        rels_name = "xl/_rels/workbook.xml.rels"
        targets = {}
        if rels_name in self.parts:
            for rel in self.tree(rels_name).iter(f"{REL_NS}Relationship"):
                if rel.get("TargetMode") != "External":
                    targets[rel.get("Id")] = _resolve(wb, rel.get("Target", ""))
        shared = self._shared_strings()
        for rid, _name in hidden:
            part = targets.get(rid)
            if part not in self.parts:
                continue
            root = self.tree(part)
            data = root.find(f"{X}sheetData")
            if data is None:
                continue
            text = " ".join(self._cell_text(c, shared) for c in data.iter(f"{X}c"))
            if find_injections(text, hidden=True):
                for row in list(data):
                    data.remove(row)
                self.dirty.add(part)
                self.note(LABEL_HIDDEN_SHEET)

    def _shared_strings(self) -> list[str]:
        name = "xl/sharedStrings.xml"
        if name not in self.parts:
            return []
        return ["".join(t.text or "" for t in si.iter(f"{X}t")) for si in self.tree(name).iter(f"{X}si")]

    @staticmethod
    def _cell_text(c: ET.Element, shared: list[str]) -> str:
        if c.get("t") == "inlineStr":
            return "".join(t.text or "" for t in c.iter(f"{X}t"))
        v = c.find(f"{X}v")
        if v is None or not v.text:
            return ""
        if c.get("t") == "s":
            return shared[int(v.text)] if v.text.isdigit() and int(v.text) < len(shared) else ""
        return v.text

    def _strip_invisible(self, root: ET.Element, tag: str) -> bool:
        changed = False
        for t in root.iter(tag):
            if t.text and any(ord(ch) in INVISIBLE for ch in t.text):
                t.text = "".join(ch for ch in t.text if ord(ch) not in INVISIBLE)
                changed = True
        if changed:
            self.note(LABEL_INVISIBLE)
        return changed

    def clean_metadata(self) -> None:
        name = "docProps/core.xml"
        if name not in self.parts:
            return
        root = self.tree(name)
        for el in root:
            if el.tag in CORE_FIELDS and el.text:
                value = "".join(ch for ch in el.text if ord(ch) not in INVISIBLE)
                if find_injections(value, hidden=True) or URL_RE.search(value):
                    value = ""
                if value != el.text:
                    el.text = value
                    self.dirty.add(name)
                    self.note(LABEL_METADATA)


def disarm_office(data: bytes) -> tuple[bytes, str, list[str]]:
    """Returns (cleaned package, output extension, what was removed)."""
    c = Cleaner(read_package(data))
    gone = c.drop_parts()
    ext = c.fix_content_types(gone)
    c.clear_references(c.fix_rels(gone))
    if ext == "docx":
        c.clean_word_text()
    elif ext == "xlsx":
        c.clean_sheet_text()
        c.clear_hidden_sheets()
    c.clean_metadata()
    c.flush()
    return write_package(c.parts), ext, c.removed


# --- PDF ---------------------------------------------------------------------

PDF_PAGES_MAX = 2000
FIELDS_MAX = 10000
# Flatten-to-images (#25): keep the docker sandbox within its 512 MB / 30 s / 64 MB /tmp limits.
FLATTEN_MAX_PAGES = 50
FLATTEN_DPI = 150
FLATTEN_TIMEOUT_S = 15
FLATTEN_OUTPUT = "flattened.pdf"


def disarm_pdf(data: bytes) -> tuple[bytes, list[str]]:
    """Remove JavaScript, automatic actions, launch actions and embedded files (pikepdf)."""
    import pikepdf
    from pikepdf import Name

    removed: list[str] = []

    def note(label: str) -> None:
        if label not in removed:
            removed.append(label)

    def bad_action(action) -> str | None:
        if not isinstance(action, pikepdf.Dictionary):
            return None
        kind = action.get("/S")
        if kind == Name.JavaScript:
            return LABEL_PDF_JS
        if kind in (Name.Launch, Name.ImportData, Name.SubmitForm):
            return LABEL_PDF_LAUNCH
        nxt = action.get("/Next")  # a chain can hide JavaScript behind a harmless first action
        for a in (nxt if isinstance(nxt, pikepdf.Array) else [nxt] if nxt is not None else []):
            if bad_action(a):
                return bad_action(a)
        return None

    def strip_aa(obj) -> None:
        if "/AA" in obj:
            del obj["/AA"]
            note(LABEL_PDF_AUTO)

    with pikepdf.open(io.BytesIO(data)) as pdf:
        if len(pdf.pages) > PDF_PAGES_MAX:
            raise ValueError(f"more than {PDF_PAGES_MAX} pages")
        root = pdf.Root
        if "/OpenAction" in root:
            del root["/OpenAction"]
            note(LABEL_PDF_AUTO)
        strip_aa(root)
        names = root.get("/Names")
        if isinstance(names, pikepdf.Dictionary):
            if "/JavaScript" in names:
                del names["/JavaScript"]
                note(LABEL_PDF_JS)
            if "/EmbeddedFiles" in names:
                del names["/EmbeddedFiles"]
                note(LABEL_PDF_FILES)
        for page in pdf.pages:
            strip_aa(page.obj)
            annots = page.obj.get("/Annots")
            if not isinstance(annots, pikepdf.Array):
                continue
            keep = pikepdf.Array()
            for annot in annots:
                if not isinstance(annot, pikepdf.Dictionary):
                    continue
                if annot.get("/Subtype") == Name.FileAttachment:
                    note(LABEL_PDF_FILES)
                    continue
                strip_aa(annot)
                label = bad_action(annot.get("/A"))
                if label:
                    del annot["/A"]
                    note(label)
                keep.append(annot)
            page.obj.Annots = keep
        form = root.get("/AcroForm")
        if isinstance(form, pikepdf.Dictionary):
            if "/XFA" in form:  # XFA forms can carry scripts
                del form["/XFA"]
                note(LABEL_PDF_JS)
            stack, seen = list(form.get("/Fields") or []), 0
            while stack and seen < FIELDS_MAX:
                field = stack.pop()
                seen += 1
                if not isinstance(field, pikepdf.Dictionary):
                    continue
                strip_aa(field)
                label = bad_action(field.get("/A"))
                if label:
                    del field["/A"]
                    note(label)
                stack.extend(field.get("/Kids") or [])
        pdf.remove_unreferenced_resources()
        out = io.BytesIO()
        pdf.save(out)
    return out.getvalue(), removed


def flatten_pdf(data: bytes, out_dir: Path) -> Path | None:
    """Render every page to an image with pdftoppm, then rebuild an image-only PDF with img2pdf.

    Returns the written path, or None when the PDF is too large or conversion tools fail.
    Best effort: the normal cleaned.pdf is still offered if flattening is unavailable.
    """
    try:
        import img2pdf
        import pikepdf
    except ImportError:
        return None
    try:
        with pikepdf.open(io.BytesIO(data)) as pdf:
            pages = len(pdf.pages)
        if pages < 1 or pages > FLATTEN_MAX_PAGES:
            return None
        with tempfile.TemporaryDirectory(prefix="sgflatten-") as td:
            src = Path(td) / "input.pdf"
            src.write_bytes(data)
            base = Path(td) / "page"
            proc = subprocess.run(
                ["pdftoppm", "-jpeg", "-r", str(FLATTEN_DPI), "-jpegopt", "quality=85",
                 str(src), str(base)],
                capture_output=True, timeout=FLATTEN_TIMEOUT_S,
            )
            if proc.returncode != 0:
                return None
            images = sorted(Path(td).glob("page-*.jpg"))
            if not images:
                return None
            out_bytes = img2pdf.convert([str(p) for p in images])
        if not isinstance(out_bytes, (bytes, bytearray)) or not out_bytes:
            return None
        out = out_dir / FLATTEN_OUTPUT
        _write_atomic(out, bytes(out_bytes))
        return out
    except Exception:  # noqa: BLE001 - optional feature; never lose the normal cleaned copy
        return None


# --- entry point -------------------------------------------------------------


def disarm(input_path: Path, out_dir: Path) -> dict:
    data = input_path.read_bytes()
    if len(data) > INPUT_MAX:
        raise ValueError("input larger than 50 MB")
    if data[:4] == b"PK\x03\x04":
        cleaned, ext, removed = disarm_office(data)
    elif data[:1024].lstrip().startswith(b"%PDF-"):
        (cleaned, removed), ext = disarm_pdf(data), "pdf"
    else:
        raise Unsupported("only Office documents and PDFs are cleaned")
    output = f"cleaned.{ext}"
    _write_atomic(out_dir / output, cleaned)
    report = {"removed": removed, "output": output}
    if ext == "pdf":
        flat = flatten_pdf(cleaned, out_dir)
        if flat is not None:
            report["flattened"] = flat.name
    _write_atomic(out_dir / "disarm.json", json.dumps(report).encode("utf-8"))
    return report


def _write_atomic(path: Path, body: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(body)
    os.replace(tmp, path)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: disarm.py <input> <output_dir>", file=sys.stderr)
        return 2
    input_path, out_dir = Path(argv[1]), Path(argv[2])
    if not input_path.is_file() or not out_dir.is_dir():
        print("disarm.py: input or output folder not found", file=sys.stderr)
        return 2
    try:
        report = disarm(input_path, out_dir)
    except Unsupported as exc:
        print(f"disarm.py: not cleaned: {exc}", file=sys.stderr)
        return 3
    except Exception as exc:  # noqa: BLE001 - report, never crash with a traceback of hostile data
        print(f"disarm.py: failed: {type(exc).__name__}: {str(exc)[:300]}", file=sys.stderr)
        return 1
    print(f"disarm.py: wrote {report['output']}, removed: {', '.join(report['removed']) or 'nothing'}",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
