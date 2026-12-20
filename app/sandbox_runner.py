"""Start sandbox containers (specs.md 3, 12; issue #6).

Every container gets the hardening flags from specs.md 3: no network, read-only root,
a small /tmp, 512 MB / 1 CPU / 64 pids, uid 1000, no-new-privileges, and no Linux
capabilities. Only the job folder is mounted, at /job. It is killed after
SANDBOX_TIMEOUT_S; a timeout is reported, never raised.

    runner = get_runner()
    result = runner.run(job_dir, ["python", "-I", "/app/analyze.py", "/job/input", "/job/evidence.json"],
                        step="analyze")
    result.timed_out, result.returncode

Tests swap in a fake with set_runner(); anything with the same run() works.
"""

from __future__ import annotations

import logging
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from app.config import Settings, get_settings

log = logging.getLogger("safegate.sandbox")

# docker run's own failures (no daemon, image missing, bad flag) use these exit codes,
# not the analyzer's: 125 docker itself, 126 command cannot run, 127 command not found.
DOCKER_ERROR_CODES = {125, 126, 127}
STDERR_MAX = 2000
KILL_TIMEOUT_S = 10


class SandboxUnavailable(Exception):
    """Docker or the sandbox image is missing: no scan can run. Not the file's fault."""


@dataclass(frozen=True)
class RunResult:
    returncode: int | None  # None when the container was killed for taking too long
    timed_out: bool
    seconds: float
    stderr: str = ""  # internal only: may quote the hostile file, never sent to users or the LLM


class Runner(Protocol):
    def run(self, job_dir: Path, argv: list[str], step: str) -> RunResult: ...


def hardening_flags() -> list[str]:
    """The isolation flags of specs.md 3 (tests/test_sandbox_image.py uses the same set)."""
    return [
        "--rm",
        "--network", "none",
        "--read-only", "--tmpfs", "/tmp:size=64m",
        "--memory", "512m", "--memory-swap", "512m",  # no swap on top of the 512 MB
        "--cpus", "1", "--pids-limit", "64",
        "--user", "1000:1000",
        "--security-opt", "no-new-privileges",
        "--cap-drop", "ALL",
    ]


def container_name(job_id: str, step: str) -> str:
    return f"safegate-{job_id}-{step}"


class DockerRunner:
    def __init__(self, settings: Settings):
        self.settings = settings

    def command(self, job_dir: Path, argv: list[str], name: str) -> list[str]:
        # The host's Docker resolves the -v path, so it must be absolute. In the app container
        # /data is the same path on the host (docker-compose.yml).
        host_dir = Path(job_dir).resolve()
        volumes = ["-v", f"{host_dir}:/job:rw"]
        # Active learned rules written by the Rule Agent (#32), mounted read-only.
        learned_dir = self.settings.DATA_DIR / "rules" / "learned"
        if learned_dir.is_dir():
            volumes += ["-v", f"{learned_dir.resolve()}:/app/rules/learned:ro"]
        patterns = self.settings.DATA_DIR / "rules" / "learned_patterns.json"
        if patterns.is_file():
            volumes += ["-v", f"{patterns.resolve()}:/app/rules/learned_patterns.json:ro"]
        return [
            self.settings.DOCKER_BIN, "run",
            "--name", name,
            "--label", "safegate.sandbox=1",
            *hardening_flags(),
            *volumes,
            self.settings.SANDBOX_IMAGE,
            *argv,
        ]

    def run(self, job_dir: Path, argv: list[str], step: str) -> RunResult:
        name = container_name(Path(job_dir).name, step)
        cmd = self.command(job_dir, argv, name)
        timeout = self.settings.SANDBOX_TIMEOUT_S
        started = time.monotonic()
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            # subprocess only killed the docker CLI; the container itself is still running.
            self._kill(name)
            seconds = time.monotonic() - started
            log.warning("sandbox %s killed after %.1f s", name, seconds)
            return RunResult(returncode=None, timed_out=True, seconds=seconds)
        except OSError as exc:  # docker binary missing
            raise SandboxUnavailable(f"cannot run {self.settings.DOCKER_BIN}: {exc}") from exc

        seconds = time.monotonic() - started
        stderr = proc.stderr.decode("utf-8", "replace")[-STDERR_MAX:]
        if proc.returncode in DOCKER_ERROR_CODES:
            raise SandboxUnavailable(f"docker run failed ({proc.returncode}): {stderr.strip()[-300:]}")
        log.info("sandbox %s exit %s in %.1f s", name, proc.returncode, seconds)
        return RunResult(returncode=proc.returncode, timed_out=False, seconds=seconds, stderr=stderr)

    def _kill(self, name: str) -> None:
        # rm -f kills and removes in one go; plain kill leaves removal to --rm, which lags.
        try:
            subprocess.run([self.settings.DOCKER_BIN, "rm", "-f", name], capture_output=True, timeout=KILL_TIMEOUT_S)
        except (OSError, subprocess.TimeoutExpired):
            log.error("could not kill sandbox %s", name)


_runner: Runner | None = None


def set_runner(runner: Runner | None) -> None:
    """Replace the runner (tests). None goes back to Docker."""
    global _runner
    _runner = runner


def get_runner() -> Runner:
    return _runner if _runner is not None else DockerRunner(get_settings())
