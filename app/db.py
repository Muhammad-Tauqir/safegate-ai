"""SQLite persistence (specs.md 6.4, issue #8).

One engine per DB_URL, created on first use; tables are created then too, so a fresh
deployment needs no migration step. Routes take a session with `Depends(get_session)`.

    save_scan(session, result)   ScanResult -> scans + findings rows (replaces an earlier save)
    load_scan(session, job_id)   rows -> the same ScanResult, or None
    recent_scans(session, limit) newest scans, anonymised (no job_id, name or hash)
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from sqlalchemy import Engine, event
from sqlalchemy.engine import make_url
from sqlmodel import Session, SQLModel, col, create_engine, delete, func, select

from app.config import get_settings
from app.models import Finding, FindingRow, RecentScan, ScanResult, ScanRow

_engines: dict[str, Engine] = {}


def get_engine(url: str | None = None) -> Engine:
    url = url or get_settings().DB_URL
    engine = _engines.get(url)
    if engine is None:
        engine = _engines[url] = _create(url)
    return engine


def _create(url: str) -> Engine:
    parsed = make_url(url)
    is_sqlite = parsed.get_backend_name() == "sqlite"
    if is_sqlite and parsed.database and parsed.database != ":memory:":
        Path(parsed.database).parent.mkdir(parents=True, exist_ok=True)

    # FastAPI runs sync dependencies in a thread pool, so one connection may cross threads.
    engine = create_engine(url, connect_args={"check_same_thread": False} if is_sqlite else {})
    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(conn, _record):
            cur = conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

    SQLModel.metadata.create_all(engine)
    return engine


def dispose_engines() -> None:
    """Close every engine (app shutdown; tests use it to simulate a restart)."""
    for engine in _engines.values():
        engine.dispose()
    _engines.clear()


def get_session() -> Iterator[Session]:
    with Session(get_engine()) as session:
        yield session


def save_scan(session: Session, result: ScanResult) -> ScanRow:
    """Store a finished scan. Saving the same job_id again replaces the earlier rows."""
    old = session.exec(select(ScanRow).where(ScanRow.job_id == result.job_id)).first()
    if old is not None:
        session.exec(delete(FindingRow).where(FindingRow.scan_id == old.id))
        session.delete(old)
        session.flush()

    data = result.model_dump(mode="json")
    row = ScanRow(
        job_id=result.job_id,
        type=result.type,
        sha256=result.file.sha256 if result.file else None,
        file_name=result.file.name if result.file else None,
        verdict=result.verdict,
        score=result.score,
        language=result.explanation.language,
        created_at=result.created_at,
        explanation=data["explanation"],
        disarm=data["disarm"],
        checks_run=data["checks_run"],
        file_info=data["file"],
        url_info=data["url"],
        text_info=data["text"],
    )
    session.add(row)
    session.flush()  # assigns row.id

    session.add_all(
        FindingRow(
            scan_id=row.id,
            finding_id=f.id,
            category=f.category,
            severity=f.severity,
            title=f.title,
            detail=f.detail,
            location=f.location,
            snippet=f.snippet,
            count=f.count,
        )
        for f in result.findings
    )
    session.commit()
    session.refresh(row)
    return row


def load_scan(session: Session, job_id: str) -> ScanResult | None:
    row = session.exec(select(ScanRow).where(ScanRow.job_id == job_id)).first()
    if row is None:
        return None
    findings = session.exec(select(FindingRow).where(FindingRow.scan_id == row.id).order_by(FindingRow.id)).all()
    return ScanResult(
        job_id=row.job_id,
        type=row.type,
        verdict=row.verdict,
        score=row.score,
        findings=[
            Finding(
                id=f.finding_id,
                category=f.category,
                severity=f.severity,
                title=f.title,
                detail=f.detail,
                location=f.location,
                snippet=f.snippet,
                count=f.count,
            )
            for f in findings
        ],
        explanation=row.explanation,
        file=row.file_info,
        url=row.url_info,
        text=row.text_info,
        disarm=row.disarm,
        checks_run=row.checks_run or [],
        created_at=row.created_at,
    )


def recent_scans(session: Session, limit: int = 20) -> list[RecentScan]:
    """Newest first. Only columns that cannot lead back to a file or a download."""
    counts = (
        select(FindingRow.scan_id, func.count(FindingRow.id).label("n"))
        .group_by(FindingRow.scan_id)
        .subquery()
    )
    rows = session.exec(
        select(ScanRow.type, ScanRow.verdict, ScanRow.score, ScanRow.language, ScanRow.created_at, counts.c.n)
        .outerjoin(counts, counts.c.scan_id == ScanRow.id)
        .order_by(col(ScanRow.created_at).desc(), col(ScanRow.id).desc())
        .limit(limit)
    ).all()
    return [
        RecentScan(type=t, verdict=v, score=sc, language=lang, findings=n or 0, created_at=at)
        for t, v, sc, lang, at, n in rows
    ]
