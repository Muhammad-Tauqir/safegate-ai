"""Shared pieces for sandbox analyzers: the job context, finding IDs and snippet escaping.

The sandbox image cannot import app/, so the file-analysis finding IDs from
app/findings.py (specs.md 6.2) are copied here. tests/test_sandbox_analyze.py checks
that the two tables agree; change both together.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

SNIPPET_MAX = 80
SEVERITIES = ("critical", "high", "medium", "low", "info")


class FindingSpec(NamedTuple):
    category: str
    severity: str
    title: str


# Only the IDs a file analyzer can emit. Link and message IDs belong to the app.
PREFIX_IDS: dict[str, FindingSpec] = {
    "YARA_MATCH:": FindingSpec("yara", "medium", "Matched a known threat pattern"),
}

FINDINGS: dict[str, FindingSpec] = {
    "TYPE_MISMATCH": FindingSpec("file_type", "high", "Extension does not match real file type"),
    "DOUBLE_EXTENSION": FindingSpec("file_type", "high", "File name has a double extension"),
    "EXECUTABLE_CONTENT": FindingSpec("file_type", "critical", "File contains a program"),
    "VBA_MACRO_PRESENT": FindingSpec("office", "medium", "Document contains macros"),
    "VBA_AUTOEXEC": FindingSpec("office", "high", "Macro runs automatically when opened"),
    "VBA_SUSPICIOUS_KEYWORD": FindingSpec("office", "high", "Macro uses risky commands"),
    "OFFICE_EXTERNAL_LINK": FindingSpec("office", "medium", "Document loads content from the internet"),
    "PDF_JAVASCRIPT": FindingSpec("pdf", "high", "PDF contains JavaScript"),
    "PDF_OPENACTION": FindingSpec("pdf", "medium", "PDF runs an action when opened"),
    "PDF_LAUNCH": FindingSpec("pdf", "critical", "PDF tries to launch a program"),
    "PDF_EMBEDDED_FILE": FindingSpec("pdf", "medium", "PDF has a file hidden inside it"),
    "HIDDEN_TEXT_COLOR": FindingSpec("hidden_text", "medium", "Text hidden with white or invisible color"),
    "HIDDEN_TEXT_TINY": FindingSpec("hidden_text", "medium", "Text too small to read"),
    "ZERO_WIDTH_CHARS": FindingSpec("hidden_text", "medium", "Invisible characters in the text"),
    "HIDDEN_COMMENT": FindingSpec("hidden_text", "low", "Hidden comment in the document"),
    "SUSPICIOUS_METADATA": FindingSpec("hidden_text", "low", "Unusual text in document properties"),
    "PROMPT_INJECTION": FindingSpec("injection", "high", "Instructions aimed at AI tools"),
    "PROMPT_INJECTION_HIDDEN": FindingSpec("injection", "critical", "Hidden instructions aimed at AI tools"),
    "PARSE_ERROR": FindingSpec("system", "low", "Part of the file could not be checked"),
}


def lookup(finding_id: str) -> FindingSpec | None:
    if finding_id in FINDINGS:
        return FINDINGS[finding_id]
    for prefix, spec in PREFIX_IDS.items():
        if finding_id.startswith(prefix) and len(finding_id) > len(prefix):
            return spec
    return None


# Cc control, Cf format (zero-width, bidi overrides), Co private use, Cs surrogates,
# Zl/Zp line and paragraph separators.
_ESCAPE_CATEGORIES = {"Cc", "Cf", "Co", "Cs", "Zl", "Zp"}


def clean_snippet(text: Any, limit: int = SNIPPET_MAX) -> str | None:
    """Untrusted text made safe to show and to quote to the LLM (specs.md 6.1).

    Invisible and control characters become <U+XXXX> so they are visible, newlines and
    tabs become spaces, and the result is cut to `limit` chars without splitting a <U+…>.
    """
    if text is None:
        return None
    tokens: list[str] = []
    for ch in str(text):
        if ch in "\r\n\t":
            tokens.append(" ")
        elif unicodedata.category(ch) in _ESCAPE_CATEGORIES:
            tokens.append(f"<U+{ord(ch):04X}>")
        else:
            tokens.append(ch)
    out, used = [], 0
    for i, tok in enumerate(tokens):
        if used + len(tok) > limit or (used + len(tok) == limit and i < len(tokens) - 1):
            out.append("…")
            break
        out.append(tok)
        used += len(tok)
    return "".join(out).strip()


def finding(finding_id: str, detail: str, *, location: str | None = None,
            snippet: Any = None, severity: str | None = None) -> dict:
    """Build a finding with the canonical category/title and default severity."""
    spec = lookup(finding_id)
    if spec is None:
        raise ValueError(f"unknown finding id {finding_id!r}")
    return {
        "id": finding_id,
        "category": spec.category,
        "severity": severity or spec.severity,
        "title": spec.title,
        "detail": detail,
        "location": location,
        "snippet": clean_snippet(snippet),
    }


@dataclass
class Context:
    """What every analyzer gets. Treat path's contents as hostile."""

    job_id: str
    path: Path  # the uploaded bytes (no extension)
    original_name: str  # raw upload name, for double-extension / RTL tricks
    display_name: str  # sanitized; this is what goes into evidence
    claimed_ext: str | None
    size: int
    sha256: str
    # FileInfo being built. The filetype check fills detected_mime / detected_ext.
    file: dict = field(default_factory=dict)
    # Analyzers may leave results here for later ones (e.g. hidden text -> injection).
    shared: dict = field(default_factory=dict)
    _data: bytes | None = field(default=None, repr=False)

    def read_bytes(self) -> bytes:
        if self._data is None:
            self._data = self.path.read_bytes()
        return self._data


# --- Text shared between analyzers (#19, #21, #26) ---------------------------------
# Producers (office, later pdf) fill ctx.shared; consumers read it with text_parts().
#   "text_parts":      list[(location, text)]   all extracted text, hidden or not
#   "runs":            list[(location, text, props)]  docx runs; props: color, size_pt, vanish, shaded
#   "comments":        list[(location, text)]   document comments
#   "metadata":        list[(field, value)]     core properties (author, comments, keywords…)
#   "hidden_segments": list[(location, text)]   hidden text found by pdf/hidden_text, read by injection

TEXT_MAX_CHARS = 2_000_000


def text_parts(ctx: Context) -> list[tuple[str, str]]:
    """Extracted text; for a plain-text file, the file itself (decoded, capped)."""
    if "text_parts" in ctx.shared:
        return ctx.shared["text_parts"]
    mime = (ctx.file or {}).get("detected_mime") or ""
    if mime.startswith("text/") or mime in {"application/json", "application/csv"}:
        text = ctx.read_bytes()[: TEXT_MAX_CHARS * 2].decode("utf-8", "replace")[:TEXT_MAX_CHARS]
        ctx.shared["text_parts"] = [("text", text)]
        return ctx.shared["text_parts"]
    return []
