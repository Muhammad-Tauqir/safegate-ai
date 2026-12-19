"""YARA engine: base and learned rules on the raw file and on extracted text (specs.md 8.4; issue #18).

Rules are compiled from rules/base/*.yar (hand-written) and rules/learned/*.yar
(written by the Rule Agent, #32) with includes=False, so a rule can never pull in
another file from disk. Every rule carries meta severity, description and author:

    rule EICAR_Test_File {
      meta:
        severity = "high"
        description = "EICAR antivirus test string"
        author = "safegate"
      strings:
        $e = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
      condition:
        $e
    }

A match becomes finding YARA_MATCH:<rule name>. Severity comes from the rule's
meta (falling back to "medium" if it is missing or not a valid severity);
detail is the rule's description.

Matching runs on:
  - the raw bytes of the file (location "file content");
  - every extracted text part the office/pdf analyzers left in
    ctx.shared["text_parts"] (or a plain-text file's own text), at that part's
    location. Compressed content (docx ZIPs, PDF streams) hides strings from raw
    matching, so Office, PDF and prompt-injection rules need the extracted text.

A rule that matches both the raw file and its extracted text is reported once.
A rule file that fails to compile is skipped with a warning on stderr, so one
bad learned rule cannot switch off the base rules.
"""

from __future__ import annotations

import sys
from pathlib import Path

from analyzers.base import SEVERITIES, Context, finding, text_parts

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
BASE_DIR = RULES_DIR / "base"
LEARNED_DIR = RULES_DIR / "learned"
DEFAULT_SEVERITY = "medium"


def rule_files(base_dir: Path | str | None = None, learned_dir: Path | str | None = None) -> list[Path]:
    """Every *.yar file in base/ then learned/, sorted by file name."""
    files: list[Path] = []
    for folder in (BASE_DIR if base_dir is None else Path(base_dir),
                   LEARNED_DIR if learned_dir is None else Path(learned_dir)):
        if folder.is_dir():
            files.extend(sorted(p for p in folder.iterdir() if p.is_file() and p.suffix.lower() == ".yar"))
    return files


def load_rules(base_dir: Path | str | None = None, learned_dir: Path | str | None = None) -> list:
    """Compile the rule files. A file that fails to compile is skipped."""
    import yara

    compiled = []
    for path in rule_files(base_dir, learned_dir):
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
            compiled.append(yara.compile(source=source, includes=False))
        except (OSError, UnicodeError, yara.Error) as exc:
            print(f"yara_engine: skipping {path.name}: {exc}", file=sys.stderr)
    return compiled


def run(ctx: Context) -> list[dict]:
    rules_list = load_rules()
    if not rules_list:
        return []

    targets: list[tuple[str, bytes]] = [("file content", ctx.read_bytes())]
    for location, text in text_parts(ctx):
        if text:
            targets.append((location, text.encode("utf-8", "replace")))

    findings: list[dict] = []
    seen: set[str] = set()
    for location, data in targets:
        for rules in rules_list:
            for match in rules.match(data=data):
                if match.rule in seen:
                    continue  # raw + extracted text, or two files, matched the same rule
                seen.add(match.rule)
                findings.append(_make_finding(match, location))
    return findings


def _make_finding(match, location: str) -> dict:
    meta = getattr(match, "meta", None) or {}
    severity = str(meta.get("severity") or "").strip().lower()
    if severity not in SEVERITIES:
        severity = DEFAULT_SEVERITY
    description = meta.get("description")
    detail = str(description).strip() if description else f"Matched the {match.rule} YARA rule."
    return finding(f"YARA_MATCH:{match.rule}", detail, location=location,
                   snippet=_matched_text(match), severity=severity)


def _matched_text(match) -> str | None:
    """The bytes of the first matching string, decoded for the evidence snippet."""
    for string in getattr(match, "strings", None) or []:
        for instance in getattr(string, "instances", None) or []:
            data = getattr(instance, "matched_data", None)
            if data:
                return data.decode("utf-8", "replace")
    return None
