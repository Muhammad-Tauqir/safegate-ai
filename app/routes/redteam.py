"""Red Team endpoints (specs.md 7, 8.14, 8.16; issue #31).

POST /api/redteam/round       X-Admin-Token, {"n": 10} -> 202 {round_id, status}; runs in the background
GET  /api/redteam/round/{id}  progress / summary of a round (the UI polls this)
GET  /api/redteam/scoreboard  rounds history + current metrics + learned rules
"""

from __future__ import annotations

import hmac

from fastapi import APIRouter, BackgroundTasks, Depends, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlmodel import Session, select

from app.config import Settings, get_settings
from app.db import get_engine, get_session
from app.errors import ApiError
from app.models import RedteamRound, RedteamSample, RuleRow
from app.redteam import red_agent
from app.redteam import runner as rt
from app.redteam import runner as rt
from app.sandbox_runner import Runner, get_runner

router = APIRouter(prefix="/api/redteam")

HISTORY_LIMIT = 50


class RoundRequest(BaseModel):
    n: int = Field(rt.N_DEFAULT, ge=rt.N_MIN, le=rt.N_MAX)


def require_admin(x_admin_token: str | None = Header(None),
                  settings: Settings = Depends(get_settings)) -> None:
    if not x_admin_token or not hmac.compare_digest(x_admin_token.encode(), settings.ADMIN_TOKEN.encode()):
        raise ApiError(401)


@router.post("/round", status_code=202, dependencies=[Depends(require_admin)])
def start_round(background: BackgroundTasks, body: RoundRequest | None = None,
                settings: Settings = Depends(get_settings),
                session: Session = Depends(get_session),
                runner: Runner = Depends(get_runner)) -> JSONResponse:
    n = (body or RoundRequest()).n
    if rt.current_round() is not None:
        raise ApiError(409, "round_running", f"Round {rt.current_round()} is still running.")
    row = rt.start_round(session)
    if not rt.try_claim(row.id):
        session.delete(row)
        session.commit()
        raise ApiError(409, "round_running", "Another round is still running.")
    background.add_task(
        rt.run_in_background,
        get_engine(settings.DB_URL),
        settings,
        runner,
        row.id,
        n,
        planner=lambda count: red_agent.plan_tests(count, settings),
    )
    return JSONResponse({"round_id": row.id, "status": "running", "n": n}, status_code=202)


@router.get("/round/{round_id}")
def get_round(round_id: int, session: Session = Depends(get_session)) -> dict:
    progress = rt.get_progress(round_id)
    if progress is not None:
        return progress.to_dict()
    row = session.get(RedteamRound, round_id)
    if row is None:
        raise ApiError(404)
    samples = session.exec(select(RedteamSample).where(RedteamSample.round_id == round_id)).all()
    return {
        **_round_dict(row), "status": "done" if row.samples else "failed",
        "results": [{"technique": s.technique, "file_name": s.file_name, "caught": s.caught,
                     "finding_ids": s.finding_ids or []} for s in samples],
    }


def _round_dict(row: RedteamRound) -> dict:
    return {
        "round_id": row.id, "started_at": row.started_at.isoformat() if row.started_at else None,
        "samples": row.samples, "caught": row.caught, "missed": row.missed,
        "detection_rate": row.detection_rate, "fp_rate": row.fp_rate, "rules_added": row.rules_added,
    }


@router.get("/scoreboard")
def scoreboard(session: Session = Depends(get_session)) -> dict:
    rounds = session.exec(select(RedteamRound).where(RedteamRound.samples > 0)
                          .order_by(RedteamRound.id.desc()).limit(HISTORY_LIMIT)).all()[::-1]
    misses: dict[str, int] = {}
    if rounds:
        missed_rows = session.exec(select(RedteamSample).where(
            RedteamSample.round_id.in_([r.id for r in rounds]), RedteamSample.caught == False)).all()  # noqa: E712
        for s in missed_rows:
            misses[s.technique] = misses.get(s.technique, 0) + 1
    rules = session.exec(select(RuleRow).where(RuleRow.source == "learned")
                         .order_by(RuleRow.id.desc())).all()
    origins = rule_store.rule_techniques(session)
    latest = rounds[-1] if rounds else None
    return {
        "current": {
            "detection_rate": latest.detection_rate if latest else None,
            "fp_rate": latest.fp_rate if latest else None,
            "rounds": len(rounds),
            "rules_learned": sum(r.status == "active" for r in rules),
            "running_round": rt.current_round(),
        },
        "rounds": [_round_dict(r) for r in rounds],
        "misses_by_technique": misses,
        "learned_rules": [{"id": r.id, "name": r.name, "kind": r.kind, "status": r.status,
                           "fp_count": r.fp_count,
                           "technique": origins.get(r.name),
                           "created_at": r.created_at.isoformat() if r.created_at else None}
                          for r in rules],
    }
