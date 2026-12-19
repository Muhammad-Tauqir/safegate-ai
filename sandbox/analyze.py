"""Sandbox entry point: run every analyzer on one file and write evidence.json (specs.md 8.2).

    python -I /app/analyze.py /job/input /job/evidence.json

Reads <input dir>/meta.json (written by app/intake.py) for the file name and claimed
extension. Each analyzer runs in its own try/except with a time limit: a crash or
timeout becomes a PARSE_ERROR finding and the scan goes on. Exit codes: 0 when
evidence.json was written (even if checks failed), 1 when it could not be written,
2 for bad arguments or a missing input file.

Runs inside a container with no network, as uid 1000, on a read-only root.
Imports only the standard library at top level so it can be tested on the host.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import signal
import sys
import time
import traceback
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterable

# python -I does not put the script's folder on sys.path; /app is root-owned, so this is safe.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from analyzers import REGISTRY  # noqa: E402
from analyzers.base import SEVERITIES, Context, clean_snippet, finding, lookup  # noqa: E402

PER_CHECK_SECONDS = float(os.environ.get("SAFEGATE_CHECK_TIMEOUT", "10"))
# The orchestrator kills the container at 30 s; stop early enough to still write evidence.
TOTAL_BUDGET_SECONDS = float(os.environ.get("SAFEGATE_TOTAL_BUDGET", "25"))
ERROR_MAX = 300
LOCATION_MAX = 200
DETAIL_MAX = 300

Analyzer = Callable[[Context], Iterable[dict]]


class CheckTimeout(Exception):
    pass


@contextmanager
def time_limit(seconds: float):
    """Raise CheckTimeout after `seconds` (Unix main thread only; no-op elsewhere)."""
    usable = seconds > 0 and hasattr(signal, "setitimer") and hasattr(signal, "SIGALRM")
    if not usable:
        yield
        return

    def _alarm(signum, frame):
        raise CheckTimeout(f"took longer than {seconds:g} s")

    old = signal.signal(signal.SIGALRM, _alarm)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def load_analyzers(registry: list[tuple[str, str]] = REGISTRY) -> tuple[list[tuple[str, Analyzer]], list[dict], list[str]]:
    """Import the analyzer modules. Missing modules are skipped; broken ones are reported."""
    loaded: list[tuple[str, Analyzer]] = []
    findings: list[dict] = []
    errors: list[str] = []
    for check, module_name in registry:
        full = f"analyzers.{module_name}"
        try:
            module = importlib.import_module(full)
        except ModuleNotFoundError as exc:
            if exc.name == full:
                continue  # not built yet
            findings.append(_parse_error(check, exc))
            errors.append(_error_line(check, exc))
            continue
        except Exception as exc:
            findings.append(_parse_error(check, exc))
            errors.append(_error_line(check, exc))
            continue
        loaded.append((check, module.run))
    return loaded, findings, errors


def build_context(input_path: Path) -> Context:
    meta_path = input_path.parent / "meta.json"
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if not isinstance(meta, dict):
            meta = {}
    except (OSError, ValueError):
        meta = {}

    digest = hashlib.sha256()
    size = 0
    with open(input_path, "rb") as fh:
        while chunk := fh.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)

    display = str(meta.get("display_name") or input_path.name)
    claimed = meta.get("claimed_ext")
    ctx = Context(
        job_id=str(meta.get("job_id") or input_path.parent.name),
        path=input_path,
        original_name=str(meta.get("original_name") or display),
        display_name=display,
        claimed_ext=str(claimed) if claimed else None,
        size=size,
        sha256=digest.hexdigest(),
    )
    ctx.file = {
        "name": ctx.display_name,
        "size": ctx.size,
        "sha256": ctx.sha256,
        "claimed_ext": ctx.claimed_ext,
        "detected_mime": None,
        "detected_ext": None,
    }
    return ctx


def run_checks(ctx: Context, analyzers: list[tuple[str, Analyzer]],
               per_check: float = PER_CHECK_SECONDS,
               budget: float = TOTAL_BUDGET_SECONDS) -> tuple[list[dict], list[str], list[str]]:
    """Run each analyzer in turn. Returns (findings, checks_run, errors).

    checks_run lists only the checks that finished; a failed check shows up as a
    PARSE_ERROR finding (location = check name) and a line in errors.
    """
    findings: list[dict] = []
    checks_run: list[str] = []
    errors: list[str] = []
    started = time.monotonic()

    for check, run in analyzers:
        remaining = budget - (time.monotonic() - started)
        if remaining <= 0:
            findings.append(finding("PARSE_ERROR", f"The {check} check was skipped: the scan ran out of time.",
                                    location=check))
            errors.append(f"{check}: skipped, time budget used")
            continue
        try:
            with time_limit(min(per_check, remaining)):
                raw = list(run(ctx) or [])
        except Exception as exc:  # noqa: BLE001 - any analyzer failure must not stop the scan
            findings.append(_parse_error(check, exc))
            errors.append(_error_line(check, exc))
            traceback.print_exc(file=sys.stderr)
            continue

        for item in raw:
            try:
                findings.append(normalize_finding(item))
            except (TypeError, ValueError) as exc:
                errors.append(f"{check}: dropped a bad finding: {_short(str(exc))}")
        checks_run.append(check)

    return findings, checks_run, errors


def normalize_finding(item: object) -> dict:
    """Check an analyzer's finding against the contract and fill in defaults."""
    if not isinstance(item, dict):
        raise TypeError(f"finding must be a dict, got {type(item).__name__}")
    fid = item.get("id")
    spec = lookup(fid) if isinstance(fid, str) else None
    if spec is None:
        raise ValueError(f"unknown finding id {fid!r}")
    severity = item.get("severity") or spec.severity
    if severity not in SEVERITIES:
        raise ValueError(f"{fid}: bad severity {severity!r}")
    location = item.get("location")
    return {
        "id": fid,
        "category": spec.category,
        "severity": severity,
        "title": spec.title,
        "detail": _short(str(item.get("detail") or spec.title), DETAIL_MAX),
        "location": _short(str(location), LOCATION_MAX) if location is not None else None,
        "snippet": clean_snippet(item.get("snippet")),
    }


def write_evidence(evidence: dict, out_path: Path) -> None:
    """Write atomically so the app never reads half a file."""
    tmp = out_path.with_name(out_path.name + ".tmp")
    tmp.write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, out_path)


def analyze(input_path: Path, out_path: Path,
            analyzers: list[tuple[str, Analyzer]] | None = None) -> dict:
    ctx = build_context(input_path)
    pre_findings: list[dict] = []
    pre_errors: list[str] = []
    if analyzers is None:
        analyzers, pre_findings, pre_errors = load_analyzers()
    findings, checks_run, errors = run_checks(ctx, analyzers)
    evidence = {
        "job_id": ctx.job_id,
        "file": ctx.file,
        "findings": pre_findings + findings,
        "checks_run": checks_run,
        "errors": pre_errors + errors,
    }
    write_evidence(evidence, out_path)
    return evidence


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: analyze.py <input> <evidence.json>", file=sys.stderr)
        return 2
    input_path, out_path = Path(argv[1]), Path(argv[2])
    if not input_path.is_file():
        print(f"analyze.py: input not found: {input_path}", file=sys.stderr)
        return 2
    try:
        evidence = analyze(input_path, out_path)
    except OSError as exc:
        print(f"analyze.py: failed: {exc}", file=sys.stderr)
        return 1
    print(f"analyze.py: {len(evidence['findings'])} findings, checks: {', '.join(evidence['checks_run']) or 'none'}",
          file=sys.stderr)
    return 0


# --- helpers -------------------------------------------------------------------


def _parse_error(check: str, exc: BaseException) -> dict:
    # Only the exception type goes into the finding: its message may quote the hostile file,
    # and findings are sent to the LLM. The message goes to errors, which stay internal.
    return finding("PARSE_ERROR", f"The {check} check could not finish ({type(exc).__name__}).", location=check)


def _error_line(check: str, exc: BaseException) -> str:
    return f"{check}: {type(exc).__name__}: {_short(str(exc))}"


def _short(text: str, limit: int = ERROR_MAX) -> str:
    text = clean_snippet(text, limit) or ""
    return text


if __name__ == "__main__":
    sys.exit(main(sys.argv))
