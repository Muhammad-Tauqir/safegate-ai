"""PDF analyzer: JavaScript, automatic actions, embedded files and invisible text (specs.md 8.6; issue #20).

Runs only when the filetype check detected a PDF (ctx.file["detected_ext"] == "pdf").
pikepdf (libqpdf) parses the file, so a corrupt or encrypted PDF raises and analyze.py
reports one PARSE_ERROR instead of crashing the job.

Findings:
  PDF_JAVASCRIPT      a JavaScript action (/S /JavaScript, a /JS key, or a /JavaScript name tree)
  PDF_OPENACTION      /OpenAction or /AA runs JavaScript, Launch or URI automatically; a
                      /OpenAction that only sets the opening view (GoTo or a destination
                      array) is normal in exported PDFs and is not flagged
  PDF_LAUNCH          a Launch action that can start a program
  PDF_EMBEDDED_FILE   an embedded file (/EmbeddedFiles, an /EF filespec, or /EmbeddedFile)
  HIDDEN_TEXT_COLOR   text drawn with render mode 3 (invisible) in a content stream

Text: every page's content streams are read with pikepdf.parse_content_stream; the
strings of Tj, TJ, ' and " become ctx.shared["text_parts"] as ("page N", text) for
hidden_text, injection and YARA. Invisible text is also added to
ctx.shared["hidden_segments"], so an instruction hidden that way is reported as
PROMPT_INJECTION_HIDDEN rather than PROMPT_INJECTION.
"""

from __future__ import annotations

import io

from analyzers.base import TEXT_MAX_CHARS, Context, finding

try:
    import pikepdf
except ImportError:  # dev host without pikepdf; the sandbox image installs it
    pikepdf = None

INVISIBLE_RENDER_MODE = 3
# /OpenAction and /AA are normal when they only set the view; these action kinds are not.
RISKY_AUTO_ACTIONS = {
    "/JavaScript": "a JavaScript action",
    "/Launch": "a program launch",
    "/URI": "a web link",
}


def run(ctx: Context) -> list[dict]:
    if (ctx.file or {}).get("detected_ext") != "pdf":
        return []
    if pikepdf is None:
        raise ImportError("pikepdf is not installed")

    with pikepdf.open(io.BytesIO(ctx.read_bytes())) as pdf:
        findings = structure_findings(pdf)
        parts, hidden, text_findings = page_text(pdf)

    ctx.shared["text_parts"] = parts
    ctx.shared["hidden_segments"] = hidden
    return findings + text_findings


# --- structure: actions and attachments --------------------------------------


def structure_findings(pdf) -> list[dict]:
    actions = _action_dicts(pdf)
    findings: list[dict] = []

    javascript = _first(actions, _is_javascript)
    if javascript is not None:
        location, action = javascript
        findings.append(finding("PDF_JAVASCRIPT", "The PDF contains JavaScript code.",
                                location=location, snippet=_text(action.get("/JS"))))

    automatic = next(((label, action) for label, action in actions
                      if label != "PDF action"
                      and _name(action.get("/S")) in RISKY_AUTO_ACTIONS), None)
    if automatic is not None:
        location, action = automatic
        kind = _name(action.get("/S"))
        findings.append(finding("PDF_OPENACTION",
                                f"The PDF runs {RISKY_AUTO_ACTIONS[kind]} automatically.",
                                location=location, snippet=_action_snippet(action)))

    launch = _first(actions, _is_launch)
    if launch is not None:
        location, action = launch
        findings.append(finding("PDF_LAUNCH",
                                "The PDF has a Launch action that can start a program.",
                                location=location, snippet=_text(action.get("/F"))))

    embedded = _embedded_file(pdf)
    if embedded is not None:
        name, detail = embedded
        findings.append(finding("PDF_EMBEDDED_FILE", detail,
                                location="PDF attachments", snippet=name))
    return findings


def _action_dicts(pdf) -> list[tuple[str, object]]:
    """Action dictionaries with a useful location, most specific location first."""
    found: dict[int, tuple[str, object]] = {}

    def add(label: str, obj) -> None:
        if isinstance(obj, pikepdf.Dictionary):
            found.setdefault(id(obj), (label, obj))

    for action in _actions(pdf.Root.get("/OpenAction")):
        add("catalog /OpenAction", action)
    for action in _event_actions(pdf.Root.get("/AA")):
        add("PDF additional actions", action)

    for obj in pdf.objects:
        if not isinstance(obj, pikepdf.Dictionary):
            continue
        add("PDF action", obj)
        # /A on an annotation, outline item or form field is usually a direct dictionary.
        for action in _actions(obj.get("/A")):
            add("PDF action", action)
        for action in _event_actions(obj.get("/AA")):
            add("PDF additional actions", action)
    return list(found.values())


def _actions(value):
    """The action dictionary (or action dictionaries in an array) in value."""
    if isinstance(value, pikepdf.Dictionary):
        yield value
    elif isinstance(value, pikepdf.Array):
        for item in value:
            if isinstance(item, pikepdf.Dictionary):
                yield item


def _event_actions(additional):
    """Actions in an /AA additional-actions dictionary (one value per event)."""
    if not isinstance(additional, pikepdf.Dictionary):
        return
    for value in additional.values():
        yield from _actions(value)


def _first(items, predicate):
    for item in items:
        if predicate(item[1]):
            return item
    return None


def _is_javascript(obj) -> bool:
    return "/JS" in obj or "/JavaScript" in obj or _name(obj.get("/S")) == "/JavaScript"


def _is_launch(obj) -> bool:
    return "/Launch" in obj or _name(obj.get("/S")) == "/Launch"


def _embedded_file(pdf) -> tuple[str | None, str] | None:
    for obj in pdf.objects:
        if isinstance(obj, pikepdf.Dictionary):
            if "/EmbeddedFiles" in obj:
                return None, "The PDF carries an embedded file."
            if "/EF" in obj:
                name = _text(obj.get("/UF")) or _text(obj.get("/F"))
                detail = (f"The PDF carries an embedded file ({name})." if name
                          else "The PDF carries an embedded file.")
                return name, detail
        elif isinstance(obj, pikepdf.Stream) and _name(obj.get("/Type")) == "/EmbeddedFile":
            return None, "The PDF carries an embedded file."
    return None


def _name(value) -> str | None:
    return str(value) if isinstance(value, pikepdf.Name) else None


def _text(value) -> str | None:
    return str(value) if isinstance(value, pikepdf.String) else None


def _action_snippet(action) -> str | None:
    return _text(action.get("/JS")) or _text(action.get("/F")) or _text(action.get("/URI"))


# --- text: extraction, invisible text ----------------------------------------


def page_text(pdf) -> tuple[list[tuple[str, str]], list[tuple[str, str]], list[dict]]:
    parts: list[tuple[str, str]] = []
    hidden: list[tuple[str, str]] = []
    findings: list[dict] = []
    used = 0

    for number, page in enumerate(pdf.pages, 1):
        try:
            instructions = list(pikepdf.parse_content_stream(page))
        except Exception:  # one unreadable page must not hide the rest of the PDF
            continue

        chunks: list[str] = []
        invisible: list[str] = []
        render_mode = 0
        saved_modes: list[int] = []
        for operands, operator in instructions:
            op = str(operator)
            if op == "q":
                saved_modes.append(render_mode)
            elif op == "Q":
                if saved_modes:
                    render_mode = saved_modes.pop()
            elif op == "Tr":
                mode = _int(operands[0]) if operands else None
                if mode is not None:
                    render_mode = mode
            elif op in {"Tj", "'", '"'}:
                text = _text(operands[-1]) if operands else None
                if text:
                    _add_text(text, render_mode, chunks, invisible)
            elif op == "TJ":
                text = _array_text(operands[0]) if operands else ""
                if text:
                    _add_text(text, render_mode, chunks, invisible)

        text = " ".join(chunk for chunk in chunks if chunk)
        if text and used < TEXT_MAX_CHARS:
            part = text[: TEXT_MAX_CHARS - used]
            parts.append((f"page {number}", part))
            used += len(part)

        invisible_text = " ".join(chunk for chunk in invisible if chunk)
        if invisible_text:
            invisible_text = invisible_text[:TEXT_MAX_CHARS]
            location = f"page {number}, invisible text"
            hidden.append((location, invisible_text))
            findings.append(finding(
                "HIDDEN_TEXT_COLOR",
                f"Text on page {number} is drawn invisibly (render mode 3).",
                location=location, snippet=invisible_text))
    return parts, hidden, findings


def _add_text(text: str, render_mode: int, chunks: list[str], invisible: list[str]) -> None:
    text = text.strip()
    if not text:
        return
    chunks.append(text)
    if render_mode == INVISIBLE_RENDER_MODE:
        invisible.append(text)


def _array_text(value) -> str:
    if not isinstance(value, pikepdf.Array):
        return ""
    return "".join(str(item) for item in value if isinstance(item, pikepdf.String))


def _int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
