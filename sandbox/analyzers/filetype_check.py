"""File type check: real type from magic bytes vs the claimed extension (specs.md 8.3).

Requirement IDs F-FA-1 (type vs extension) and F-FA-7 (SHA-256 + metadata). analyze.py
already hashes the file and measures its size; this check adds detected_mime and
detected_ext to ctx.file and leaves libmagic's description in ctx.shared["filetype"].

Findings:
  TYPE_MISMATCH       claimed extension is not one the detected type uses
  DOUBLE_EXTENSION    name like invoice.pdf.exe
  EXECUTABLE_CONTENT  the content is a program or script, whatever the name says

Runs first (see analyzers/__init__.py) so later checks can read detected_mime.
"""

from __future__ import annotations

import re
import unicodedata
import zipfile

from analyzers.base import Context, finding

# Read at most this much of [Content_Types].xml; a real one is a few KB.
CONTENT_TYPES_MAX = 256 * 1024

_TEXT_EXTS = frozenset({
    "txt", "text", "log", "md", "csv", "tsv", "json", "xml", "yaml", "yml", "ini", "cfg",
    "conf", "html", "htm", "js", "sh", "py", "bat", "cmd", "ps1", "vbs", "srt", "vtt",
})
_OLE_EXTS = frozenset({"doc", "dot", "xls", "xlt", "ppt", "pot", "msg"})

# Detected MIME -> (main extension, extensions a file of this type may carry).
MIME_EXTS: dict[str, tuple[str, frozenset[str]]] = {
    "application/pdf": ("pdf", frozenset({"pdf"})),
    "application/zip": ("zip", frozenset({"zip"})),
    "application/msword": ("doc", frozenset({"doc", "dot"})),
    "application/vnd.ms-excel": ("xls", frozenset({"xls", "xlt"})),
    "application/vnd.ms-powerpoint": ("ppt", frozenset({"ppt", "pot"})),
    "application/x-ole-storage": ("doc", _OLE_EXTS),
    "application/cdfv2": ("doc", _OLE_EXTS),
    "image/png": ("png", frozenset({"png"})),
    "image/jpeg": ("jpg", frozenset({"jpg", "jpeg", "jpe", "jfif"})),
    "image/gif": ("gif", frozenset({"gif"})),
    "image/webp": ("webp", frozenset({"webp"})),
    "image/bmp": ("bmp", frozenset({"bmp"})),
    "image/x-ms-bmp": ("bmp", frozenset({"bmp"})),
    "text/plain": ("txt", _TEXT_EXTS),
    "text/csv": ("csv", frozenset({"csv", "txt"})),
    "text/html": ("html", frozenset({"html", "htm", "txt"})),
    "text/xml": ("xml", frozenset({"xml", "txt"})),
    "application/json": ("json", frozenset({"json", "txt"})),
    "text/rtf": ("rtf", frozenset({"rtf", "doc"})),
    "application/x-dosexec": ("exe", frozenset({"exe", "dll", "scr", "sys", "com", "cpl", "ocx"})),
    "application/vnd.microsoft.portable-executable": ("exe", frozenset({"exe", "dll", "scr", "sys", "com", "cpl", "ocx"})),
    "application/x-msi": ("msi", frozenset({"msi"})),
    "application/x-executable": ("elf", frozenset({"elf", "bin", "so", "out"})),
    "application/x-pie-executable": ("elf", frozenset({"elf", "bin", "so", "out"})),
    "application/x-sharedlib": ("so", frozenset({"so", "elf", "bin"})),
    "application/x-mach-binary": ("macho", frozenset({"dylib", "bin"})),
    "text/x-shellscript": ("sh", frozenset({"sh", "bash", "txt"})),
    "text/x-msdos-batch": ("bat", frozenset({"bat", "cmd", "txt"})),
    "application/javascript": ("js", frozenset({"js", "mjs", "txt"})),
    "text/javascript": ("js", frozenset({"js", "mjs", "txt"})),
    "text/x-script.python": ("py", frozenset({"py", "txt"})),
    "text/x-python": ("py", frozenset({"py", "txt"})),
    "text/x-perl": ("pl", frozenset({"pl", "txt"})),
    "text/x-php": ("php", frozenset({"php", "txt"})),
}

# Main part content type in [Content_Types].xml -> (MIME, extension).
_OOXML_MAIN: list[tuple[str, str, str]] = [
    ("application/vnd.ms-word.document.macroenabled.main+xml",
     "application/vnd.ms-word.document.macroEnabled.12", "docm"),
    ("application/vnd.ms-word.template.macroenabledtemplate.main+xml",
     "application/vnd.ms-word.template.macroEnabled.12", "dotm"),
    ("application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
     "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx"),
    ("application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
     "application/vnd.openxmlformats-officedocument.wordprocessingml.template", "dotx"),
    ("application/vnd.ms-excel.sheet.macroenabled.main+xml",
     "application/vnd.ms-excel.sheet.macroEnabled.12", "xlsm"),
    ("application/vnd.ms-excel.template.macroenabled.main+xml",
     "application/vnd.ms-excel.template.macroEnabled.12", "xltm"),
    ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
     "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"),
    ("application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml",
     "application/vnd.openxmlformats-officedocument.spreadsheetml.template", "xltx"),
    ("application/vnd.ms-powerpoint.presentation.macroenabled.main+xml",
     "application/vnd.ms-powerpoint.presentation.macroEnabled.12", "pptm"),
    ("application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
     "application/vnd.openxmlformats-officedocument.presentationml.presentation", "pptx"),
]
# Every OOXML MIME maps to its own extension only: docm claimed as docx is the point.
for _ct, _mime, _ext in _OOXML_MAIN:
    MIME_EXTS[_mime.lower()] = (_ext, frozenset({_ext}))

_ZIPLIKE = {"application/zip", "application/octet-stream"} | {m.lower() for _, m, _ in _OOXML_MAIN}

# A program or script, whatever the name says.
EXECUTABLE_MIMES = frozenset({
    "application/x-dosexec",
    "application/vnd.microsoft.portable-executable",
    "application/x-msdownload",
    "application/x-msi",
    "application/x-executable",
    "application/x-pie-executable",
    "application/x-sharedlib",
    "application/x-mach-binary",
    "application/x-elf",
    "text/x-shellscript",
    "text/x-msdos-batch",
    "application/javascript",
    "text/javascript",
    "application/x-javascript",
    "text/x-script.python",
    "text/x-python",
    "text/x-perl",
    "text/x-php",
    "application/x-java-archive",
    "application/java-archive",
    "application/hta",
})

# Document-looking extension, then an extension Windows runs (specs.md 8.3, a few more of each).
DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|docx?|docm|xlsx?|xlsm|pptx?|txt|rtf|jpe?g|png|gif|zip)\s*"
    r"\.(exe|scr|com|pif|js|jse|vbs|vbe|wsf|bat|cmd|ps1|lnk|hta|msi|jar)$"
)


def detect_mime(path) -> tuple[str, str]:
    """(MIME type, description) from libmagic. Imported here so the module loads without it."""
    import magic

    return magic.from_file(str(path), mime=True), magic.from_file(str(path))


def ooxml_kind(path) -> tuple[str, str] | None:
    """(MIME, ext) for an Office Open XML file, from [Content_Types].xml; None if not OOXML."""
    try:
        with zipfile.ZipFile(path) as zf:
            try:
                info = zf.getinfo("[Content_Types].xml")
            except KeyError:
                return None
            with zf.open(info) as fh:
                text = fh.read(CONTENT_TYPES_MAX).decode("utf-8", "replace").lower()
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, EOFError):
        return None  # damaged or encrypted: keep what libmagic said
    for content_type, mime, ext in _OOXML_MAIN:
        if f'"{content_type}"' in text:
            return mime, ext
    return None


def name_for_matching(raw: str) -> str:
    """Lowercase name without invisible characters or the trailing dots/spaces Windows drops."""
    name = raw.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if unicodedata.category(ch) not in {"Cc", "Cf", "Co", "Cn"})
    return name.strip(" .").lower()


def run(ctx: Context) -> list[dict]:
    findings: list[dict] = []

    name = name_for_matching(ctx.original_name or ctx.display_name)
    m = DOUBLE_EXT_RE.search(name)
    if m:
        findings.append(finding(
            "DOUBLE_EXTENSION",
            f"The name ends in .{m.group(1)}.{m.group(2)}: it looks like a .{m.group(1)} "
            f"file but opens as .{m.group(2)}.",
            location="file name",
        ))

    mime, description = detect_mime(ctx.path)
    mime = (mime or "").split(";", 1)[0].strip().lower()
    if mime in _ZIPLIKE and ctx.read_bytes()[:4] == b"PK\x03\x04":
        kind = ooxml_kind(ctx.path)
        if kind:
            mime = kind[0].lower()
    ctx.shared["filetype"] = {"mime": mime, "description": description}

    known = MIME_EXTS.get(mime)
    ctx.file["detected_mime"] = mime or None
    ctx.file["detected_ext"] = known[0] if known else None

    claimed = (ctx.claimed_ext or "").lower()
    if known and claimed and claimed not in known[1]:
        findings.append(finding(
            "TYPE_MISMATCH",
            f"The name says .{claimed}, but the content is {mime} (usually .{known[0]}).",
            location="file name",
        ))

    if mime in EXECUTABLE_MIMES:
        findings.append(finding(
            "EXECUTABLE_CONTENT",
            f"The content is a program or script ({mime}). Opening it can run code.",
            location="file content",
        ))

    return findings
