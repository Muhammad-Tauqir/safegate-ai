"""Rules endpoint (specs.md 7, 8.15; issue #58).

GET /api/rules, guarded by X-Admin-Token, lists the base YARA rules bundled with the
sandbox plus every learned rule in the DB (active, pending and rejected).
"""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends
from sqlmodel import Session, select

from app.config import Settings, get_settings
from app.db import get_session
from app.models import RuleRow
from app.routes.redteam import require_admin

router = APIRouter(prefix="/api", dependencies=[Depends(require_admin)])

# Same rule-name shape as the sandbox YARA files and app/redteam/rule_agent.py.
_RULE_NAME_RE = re.compile(r"(?m)^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)\b")


def _rule(id: int | None, name: str, kind: str, body: str, source: str, status: str,
          fp_count: int, created_at) -> dict:
    return {
        "id": id,
        "name": name,
        "kind": kind,
        "body": body,
        "source": source,
        "status": status,
        "fp_count": fp_count,
        "created_at": created_at.isoformat() if created_at else None,
    }


def base_rules(settings: Settings) -> list[dict]:
    """Base YARA rules from the bundled rules/base/*.yar files, one entry per rule."""
    directory = settings.BASE_RULES_DIR
    if not directory.is_dir():
        return []
    out: list[dict] = []
    for path in sorted(directory.glob("*.yar")):
        try:
            body = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for name in _RULE_NAME_RE.findall(body):
            out.append(_rule(None, name, "yara", body, "base", "active", 0, None))
    return out


@router.get("/rules")
def list_rules(session: Session = Depends(get_session),
               settings: Settings = Depends(get_settings)) -> list[dict]:
    learned = session.exec(select(RuleRow).order_by(RuleRow.id)).all()
    rules = base_rules(settings)
    rules.extend(
        _rule(row.id, row.name, row.kind, row.body, row.source, row.status,
              row.fp_count, row.created_at)
        for row in learned
    )
    return rules
