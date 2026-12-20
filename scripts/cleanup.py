"""Delete job folders older than JOB_TTL_MINUTES (specs.md 11 step 10, 12; issue #10).

A job folder (DATA_DIR/jobs/<job_id>/) holds the upload, the sandbox's evidence and the
cleaned copy. Once it is older than the TTL it goes. The DB rows stay, but the original
file name is replaced with REMOVED_NAME (specs.md 12), so GET /api/scan/{job_id} still
answers with the hash, verdict and findings but not what the file was called, while
GET /api/download/{job_id} turns 404 (it checks the same TTL itself). A name is also
forgotten in the same run a folder is deleted, even if the scan row (saved after the scan
finishes) is still a few seconds younger than the TTL.

Age comes from created_at in meta.json, written by intake. If that is missing or
unreadable, the folder's modification time is used instead. Only entries named like a
job id (12 hex chars) are touched; anything else in jobs/ is left for a human. Symlinks
are never followed.

Run from the repo root:
    python scripts/cleanup.py              # delete expired job folders
    python scripts/cleanup.py --dry-run    # only list them
    python scripts/cleanup.py --ttl 5      # override JOB_TTL_MINUTES

Cron on the VM, every 15 minutes (-T: cron has no terminal):
    */15 * * * * cd /path/to/safegate-ai && docker compose exec -T app python scripts/cleanup.py
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so `python scripts/cleanup.py` finds app/

from sqlalchemy import or_  # noqa: E402
from sqlmodel import Session, col, select  # noqa: E402

from app.config import get_settings  # noqa: E402
from app.db import get_engine  # noqa: E402
from app.intake import is_job_id  # noqa: E402
from app.models import ScanRow  # noqa: E402

# Keep in sync with REMOVED_FILE_NAME in app/static/result.html (the UI translates it).
REMOVED_NAME = "(file name removed)"


@dataclass
class Report:
    deleted: list[str] = field(default_factory=list)
    kept: int = 0
    skipped: list[str] = field(default_factory=list)  # not a job folder
    failed: list[str] = field(default_factory=list)
    names_removed: int = 0


def job_created_at(job_dir: Path) -> datetime:
    """When the job was created: meta.json's created_at, else the folder's mtime (UTC, aware)."""
    try:
        meta = json.loads((job_dir / "meta.json").read_text(encoding="utf-8"))
        created = datetime.fromisoformat(meta["created_at"])
        return created if created.tzinfo else created.replace(tzinfo=timezone.utc)
    except (OSError, ValueError, KeyError, TypeError):
        return datetime.fromtimestamp(job_dir.stat().st_mtime, tz=timezone.utc)


def cleanup(jobs_dir: Path, ttl_minutes: int, now: datetime | None = None, dry_run: bool = False) -> Report:
    report = Report()
    if not jobs_dir.is_dir():
        return report
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(minutes=ttl_minutes)

    for entry in sorted(jobs_dir.iterdir()):
        if entry.is_symlink() or not entry.is_dir() or not is_job_id(entry.name):
            report.skipped.append(entry.name)
            continue
        try:
            if job_created_at(entry) > cutoff:
                report.kept += 1
                continue
            if not dry_run:
                shutil.rmtree(entry)
            report.deleted.append(entry.name)
        except OSError as exc:  # one bad folder must not stop the rest
            report.failed.append(f"{entry.name}: {exc}")
    return report


def forget_names(session: Session, jobs_dir: Path, ttl_minutes: int,
                 deleted_job_ids: Iterable[str] = (), now: datetime | None = None,
                 dry_run: bool = False) -> int:
    """Replace the stored file name of file scans whose job folder is gone.

    A scan qualifies if its folder was just deleted by cleanup() (even when the scan row is
    a little younger than the TTL, because rows are saved after the scan finishes), or if
    the row is older than the TTL and its folder no longer exists. A row whose folder is
    still on disk (e.g. deleting it failed) keeps its name for the next run. Returns how
    many rows would change.
    """
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(minutes=ttl_minutes)
    deleted = set(deleted_job_ids)
    condition = col(ScanRow.created_at) <= cutoff
    if deleted:
        condition = or_(condition, col(ScanRow.job_id).in_(deleted))
    rows = session.exec(select(ScanRow).where(ScanRow.type == "file", condition)).all()

    changed = 0
    for row in rows:
        if row.job_id not in deleted and (jobs_dir / row.job_id).exists():
            continue
        info = dict(row.file_info or {})
        if row.file_name is None and info.get("name") in (None, REMOVED_NAME):
            continue
        changed += 1
        if dry_run:
            continue
        row.file_name = None
        if info:
            info["name"] = REMOVED_NAME
            row.file_info = info  # reassign: JSON columns don't track in-place changes
        session.add(row)
    if changed and not dry_run:
        session.commit()
    return changed


def main(argv: list[str] | None = None) -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ttl", type=int, default=settings.JOB_TTL_MINUTES, help="minutes (default JOB_TTL_MINUTES)")
    parser.add_argument("--dry-run", action="store_true", help="list expired folders, delete nothing")
    args = parser.parse_args(argv)

    report = cleanup(settings.jobs_dir, args.ttl, dry_run=args.dry_run)
    try:
        with Session(get_engine(settings.DB_URL)) as session:
            report.names_removed = forget_names(
                session, settings.jobs_dir, args.ttl,
                deleted_job_ids=report.deleted, dry_run=args.dry_run,
            )
    except Exception as exc:  # noqa: BLE001 - a DB problem must not hide the folder cleanup
        report.failed.append(f"db: {type(exc).__name__}: {exc}")
    verb = "would delete" if args.dry_run else "deleted"
    print(f"cleanup: {verb} {len(report.deleted)}, kept {report.kept}, "
          f"skipped {len(report.skipped)}, failed {len(report.failed)}, "
          f"names removed {report.names_removed} (ttl {args.ttl} min, {settings.jobs_dir})")
    for name in report.deleted:
        print(f"  {verb}: {name}")
    for name in report.skipped:
        print(f"  skipped (not a job folder): {name}")
    for line in report.failed:
        print(f"  FAILED: {line}", file=sys.stderr)
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())
