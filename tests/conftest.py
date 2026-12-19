"""Shared fixtures. Every test gets a fake sandbox (no Docker), its own database file and no LLM keys."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from app import db
from app.config import get_settings
from app.sandbox_runner import RunResult, set_runner

# step -> handler(job_dir, argv) returning a RunResult (or None for exit 0)
Handler = Callable[[Path, list[str]], "RunResult | None"]


def host_path(job_dir: Path, container_path: str) -> Path:
    """/job/rescan/input -> <job_dir>/rescan/input"""
    assert container_path.startswith("/job/"), container_path
    return job_dir / container_path[len("/job/"):]


def write_evidence(job_dir: Path, argv: list[str], findings: list[dict] | None = None,
                   detected_ext: str | None = None, detected_mime: str | None = None) -> None:
    """What sandbox/analyze.py would write for argv = [..., input, evidence.json]."""
    src, out = host_path(job_dir, argv[-2]), host_path(job_dir, argv[-1])
    meta = json.loads((src.parent / "meta.json").read_text(encoding="utf-8"))
    out.write_text(json.dumps({
        "job_id": meta["job_id"],
        "file": {"name": meta["display_name"], "size": src.stat().st_size, "sha256": "x" * 64,
                 "claimed_ext": meta["claimed_ext"], "detected_mime": detected_mime,
                 "detected_ext": detected_ext if detected_ext is not None else meta["claimed_ext"]},
        "findings": findings or [],
        "checks_run": ["filetype"],
        "errors": [],
    }), encoding="utf-8")


def default_analyze(job_dir: Path, argv: list[str]) -> None:
    write_evidence(job_dir, argv)


def disarm_not_built(job_dir: Path, argv: list[str]) -> RunResult:
    return RunResult(returncode=2, timed_out=False, seconds=0.1, stderr="can't open file '/app/disarm.py'")


class FakeSandbox:
    """Stands in for DockerRunner. Records each call; behaviour per step is swappable."""

    def __init__(self):
        self.calls: list[tuple[str, list[str]]] = []
        self.handlers: dict[str, Handler] = {
            "analyze": default_analyze,
            "disarm": disarm_not_built,
            "rescan": default_analyze,
        }

    def run(self, job_dir: Path, argv: list[str], step: str) -> RunResult:
        self.calls.append((step, argv))
        result = self.handlers[step](Path(job_dir), argv)
        return result or RunResult(returncode=0, timed_out=False, seconds=0.1)

    @property
    def steps(self) -> list[str]:
        return [s for s, _ in self.calls]


@pytest.fixture(autouse=True)
def sandbox(tmp_path, monkeypatch) -> FakeSandbox:
    """Fake sandbox + a throwaway DB for every test. Tests may override DB_URL themselves."""
    monkeypatch.setenv("DB_URL", f"sqlite:///{(tmp_path / 'autouse.db').as_posix()}")
    # Never call a real LLM from tests, even if .env holds keys.
    for key in ("GROQ_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.setenv(key, "")
    get_settings.cache_clear()
    fake = FakeSandbox()
    set_runner(fake)
    yield fake
    set_runner(None)
    db.dispose_engines()
    get_settings.cache_clear()
