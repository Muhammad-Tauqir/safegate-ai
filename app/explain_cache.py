"""Explanation cache by (content key, language) (specs.md 8.12, 17; issue #13).

An LLM explanation takes seconds and can fail on a 429. A file scanned before is answered
from here instead, so the demo files come back at once, even with the LLM down.

    key = file_key(evidence.file.sha256)        # or url_key(url) / text_key(text)
    explanation = explain_cached(session, key, lang, verdict, score, findings,
                                 lambda: explainer.explain(verdict, score, findings, lang))

Rules:
- Only LLM explanations are stored. A template is instant anyway, and caching one would
  keep the LLM from ever replacing it.
- An entry is used only while the verdict, score and findings are the same as when it was
  written (`evidence_hash`). A learned rule that changes a file's findings makes the next
  scan write a fresh explanation, never show one that describes other evidence.
- The cache never fails a scan: a DB error is logged and the scan goes on uncached.

Pre-warm the demo files with scripts/prewarm.py before presenting.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Callable, Sequence

from sqlalchemy.exc import SQLAlchemyError
from sqlmodel import Session, select

from app.models import Explanation, ExplanationCacheRow, ExplanationSource, Finding, utcnow

log = logging.getLogger(__name__)


def file_key(sha256: str) -> str:
    return sha256.lower()


def url_key(url: str) -> str:
    return _sha256(f"url:{url.strip()}")


def text_key(text: str) -> str:
    return _sha256(f"text:{text}")


def evidence_hash(verdict: str, score: int, findings: Sequence[Finding]) -> str:
    """Everything the explainer reads, so a change in any of it is a cache miss."""
    items = sorted(
        (f.id, f.severity, f.title, f.detail, f.location or "", f.snippet or "", f.count) for f in findings
    )
    payload = json.dumps([str(verdict), int(score), items], ensure_ascii=False, separators=(",", ":"))
    return _sha256(payload)


def get_cached(
    session: Session, key: str, lang: str, verdict: str, score: int, findings: Sequence[Finding]
) -> Explanation | None:
    try:
        row = _row(session, key, lang)
        if row is None or row.evidence_hash != evidence_hash(verdict, score, findings):
            return None
        return Explanation.model_validate(row.explanation)
    except (SQLAlchemyError, ValueError) as exc:
        log.warning("explanation cache read failed: %s", exc)
        session.rollback()
        return None


def put_cached(
    session: Session, key: str, explanation: Explanation, verdict: str, score: int, findings: Sequence[Finding]
) -> bool:
    """Store an LLM explanation (replacing an older one). Returns False if it was not stored."""
    if explanation.source != ExplanationSource.llm.value:
        return False
    lang = explanation.language
    data = explanation.model_dump(mode="json")
    digest = evidence_hash(verdict, score, findings)
    try:
        row = _row(session, key, lang)
        if row is None:
            row = ExplanationCacheRow(content_key=key, language=lang, evidence_hash=digest, explanation=data)
        else:
            row.evidence_hash, row.explanation, row.created_at = digest, data, utcnow()
        session.add(row)
        session.commit()
        return True
    except SQLAlchemyError as exc:  # e.g. two scans of the same file racing to insert
        log.warning("explanation cache write failed: %s", exc)
        session.rollback()
        return False


def explain_cached(
    session: Session,
    key: str,
    lang: str,
    verdict: str,
    score: int,
    findings: Sequence[Finding],
    explain: Callable[[], Explanation],
) -> Explanation:
    """The cached explanation if there is one for this evidence, else `explain()` (and store it)."""
    cached = get_cached(session, key, lang, verdict, score, findings)
    if cached is not None:
        return cached
    explanation = explain()
    put_cached(session, key, explanation, verdict, score, findings)
    return explanation


def _row(session: Session, key: str, lang: str) -> ExplanationCacheRow | None:
    return session.exec(
        select(ExplanationCacheRow).where(
            ExplanationCacheRow.content_key == key, ExplanationCacheRow.language == lang
        )
    ).first()


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()
