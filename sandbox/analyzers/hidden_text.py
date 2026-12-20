"""Hidden text analyzer (specs.md 8.7; issue #21).

Reads what the office and pdf analyzers left in ctx.shared (runs, comments, metadata, text
parts, and PDF invisible text already in hidden_segments), or a plain-text file's own text,
and records what it hides in ctx.shared["hidden_segments"] for the injection check.

Findings:
  HIDDEN_TEXT_COLOR    white text (not on a dark highlight/shading) or hidden formatting
  HIDDEN_TEXT_TINY     text under 4 pt
  ZERO_WIDTH_CHARS     zero-width / bidi control characters (U+200B-200D, 2060, FEFF, 202A-202E, 2066-2069)
  HIDDEN_COMMENT       the document has comments
  SUSPICIOUS_METADATA  author/comments/keywords… hold an instruction to AI tools or a URL

Hidden runs in one paragraph are joined, so text split over many formatted runs is
read as one sentence. Text in hidden spreadsheet sheets is a hidden segment too.
Formatting set through styles counts (the office analyzer resolves it).
"""

from __future__ import annotations

import re

from analyzers.base import Context, finding, text_parts
from analyzers.injection import find_injections

TINY_PT = 4
WHITE = {"FFFFFF", "FFFFFE", "FEFEFE", "FDFDFD", "FCFCFC"}
INVISIBLE = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}
URL_RE = re.compile(r"\b(https?://|www\.)\S+", re.IGNORECASE)


def run(ctx: Context) -> list[dict]:
    segments: list[tuple[str, str]] = list(ctx.shared.get("hidden_segments", []))
    findings = run_formatting(ctx, segments)
    findings += comment_findings(ctx, segments)
    findings += metadata_findings(ctx, segments)
    findings += zero_width_findings(ctx)
    for loc, text in text_parts(ctx):
        if "(hidden)" in loc or "(veryHidden)" in loc:
            segments.append((loc, text))
    ctx.shared["hidden_segments"] = segments
    return findings


def _hidden_kind(props: dict) -> str | None:
    if props.get("vanish"):
        return "hidden formatting"
    if props.get("color") in WHITE and not props.get("shaded"):
        return "white text"
    size = props.get("size_pt")
    if size is not None and size < TINY_PT:
        return "tiny text"
    return None


def run_formatting(ctx: Context, segments: list) -> list[dict]:
    by_para: dict[str, list[str]] = {}
    kinds: dict[str, set[str]] = {}
    for loc, text, props in ctx.shared.get("runs", []):
        kind = _hidden_kind(props)
        if kind and text.strip():
            by_para.setdefault(loc, []).append(text)
            kinds.setdefault(loc, set()).add(kind)

    findings = []
    for loc, texts in by_para.items():
        joined = "".join(texts)
        segments.append((loc, joined))
        for kind in sorted(kinds[loc]):
            fid = "HIDDEN_TEXT_TINY" if kind == "tiny text" else "HIDDEN_TEXT_COLOR"
            findings.append(finding(fid, f"{len(texts)} run(s) of {kind}.", location=loc, snippet=joined))
    return findings


def comment_findings(ctx: Context, segments: list) -> list[dict]:
    comments = [(loc, text) for loc, text in ctx.shared.get("comments", []) if text.strip()]
    if not comments:
        return []
    segments.extend(comments)
    return [finding("HIDDEN_COMMENT", f"{len(comments)} comment(s) not shown on the page.",
                    location="word/comments.xml", snippet=comments[0][1])]


def metadata_findings(ctx: Context, segments: list) -> list[dict]:
    out = []
    for field, value in ctx.shared.get("metadata", []):
        segments.append((f"document properties: {field}", value))
        reasons = []
        if find_injections(value, hidden=True):
            reasons.append("an instruction to AI tools")
        if URL_RE.search(value):
            reasons.append("a link")
        if reasons:
            out.append(finding("SUSPICIOUS_METADATA", f"The '{field}' property contains {' and '.join(reasons)}.",
                               location=f"document properties: {field}", snippet=value))
    return out


def zero_width_findings(ctx: Context) -> list[dict]:
    out = []
    for loc, text in text_parts(ctx):
        body = text[1:] if text.startswith("\ufeff") else text  # a leading BOM is normal
        positions = [i for i, ch in enumerate(body) if ord(ch) in INVISIBLE]
        if not positions:
            continue
        first = positions[0]
        out.append(finding("ZERO_WIDTH_CHARS",
                           f"{len(positions)} invisible character(s), first at position {first}.",
                           location=loc, snippet=body[max(0, first - 20):first + 40]))
    return out
