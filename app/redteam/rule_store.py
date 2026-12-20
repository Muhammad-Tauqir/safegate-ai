"""Runtime storage for learned rules (specs.md 8.15; issue #32).

Accepted YARA rules live in DATA_DIR/rules/learned/<name>.yar; accepted regex
heuristics live in DATA_DIR/rules/learned_patterns.json as objects with the
`family` and `pattern` fields injection.py reads.  Both paths are mounted
read-only into every sandbox container by app/sandbox_runner.py.

Pending rules (AUTO_ACCEPT_RULES=false) are kept only in the `rules` table and
are not written to disk until an admin approves them, so the sandbox never runs
an unapproved rule.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from sqlmodel import Session, select

from app.config import Settings
from app.models import RuleOrigin, RuleRow


def learned_rules_dir(settings: Settings) -> Path:
    return settings.DATA_DIR / "rules" / "learned"


def learned_patterns_path(settings: Settings) -> Path:
    return settings.DATA_DIR / "rules" / "learned_patterns.json"


def active_rule_paths(settings: Settings) -> tuple[Path, Path]:
    return learned_rules_dir(settings), learned_patterns_path(settings)


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _existing_patterns(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):
        data = data.get("patterns", [])
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def activate_rule(settings: Settings, name: str, kind: str, body: str) -> Path:
    """Write an accepted learned rule where the sandbox will load it.

    YARA rules become rules/learned/<name>.yar.  Regex heuristics are merged into
    rules/learned_patterns.json as {"family": name, "pattern": body}.  The DB uses
    kind "heuristic" for regex rules (specs.md 6.4), so both names are accepted.
    """
    if kind == "yara":
        path = learned_rules_dir(settings) / f"{name}.yar"
        _atomic_write(path, body if body.endswith("\n") else body + "\n")
        return path
    if kind in {"regex", "heuristic"}:
        path = learned_patterns_path(settings)
        patterns = _existing_patterns(path)
        patterns = [p for p in patterns if p.get("family") != name]
        patterns.append({"family": name, "pattern": body})
        _atomic_write(path, json.dumps(patterns, ensure_ascii=False, indent=2) + "\n")
        return path
    raise ValueError(f"unsupported rule kind: {kind!r}")


def record_rule(session: Session, name: str, kind: str, body: str, status: str,
                fp_count: int = 0, technique: str | None = None) -> RuleRow:
    """Insert or update a learned RuleRow. Existing active rows are not downgraded."""
    stored_kind = "heuristic" if kind in {"regex", "heuristic"} else kind
    row = session.exec(select(RuleRow).where(RuleRow.name == name)).first()
    if row is None:
        row = RuleRow(name=name, kind=stored_kind, body=body, source="learned",
                      status=status, fp_count=fp_count)
    else:
        if row.source == "base":
            raise ValueError(f"rule name conflicts with a base rule: {name}")
        if row.status == "active" and status != "active":
            return row  # pending/rejected proposals never downgrade an active rule
        row.kind = stored_kind
        row.body = body
        row.fp_count = fp_count
        row.status = status
    session.add(row)
    if technique:
        origin = session.get(RuleOrigin, name)
        if origin is None:
            session.add(RuleOrigin(name=name, technique=technique))
        else:
            origin.technique = technique
            session.add(origin)
    session.commit()
    session.refresh(row)
    return row


def rule_techniques(session: Session) -> dict[str, str]:
    """Map learned rule name -> Red Team technique that produced it (if known)."""
    return {row.name: row.technique for row in session.exec(select(RuleOrigin)).all()}


def pending_to_active(session: Session, settings: Settings, rule_id: int) -> RuleRow:
    """Approve a pending rule: write it to the runtime store and mark it active."""
    row = session.get(RuleRow, rule_id)
    if row is None:
        raise KeyError(rule_id)
    if row.source != "learned":
        raise ValueError("only learned rules can be approved")
    if row.status == "active":
        return row
    if row.status != "pending":
        raise ValueError(f"rule is {row.status}, not pending")
    activate_rule(settings, row.name, row.kind, row.body)
    row.status = "active"
    session.add(row)
    session.commit()
    session.refresh(row)
    return row
