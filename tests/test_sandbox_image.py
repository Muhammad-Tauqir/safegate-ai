"""The built sandbox image (issue #16). Skipped unless Docker and the image are present.

    docker build -t safegate-sandbox:latest ./sandbox
    pytest tests/test_sandbox_image.py -v
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from app.models import Evidence

IMAGE = "safegate-sandbox:latest"
PROBE = Path(__file__).resolve().parent / "sandbox_probe" / "office.py"


def _image_present() -> bool:
    if not shutil.which("docker"):
        return False
    r = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True)
    return r.returncode == 0


pytestmark = pytest.mark.skipif(not _image_present(), reason=f"docker or {IMAGE} not available")

# Same hardening flags the orchestrator uses (specs.md 3).
HARDENED = [
    "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp:size=64m",
    "--memory", "512m", "--cpus", "1", "--pids-limit", "64",
    "--user", "1000:1000", "--security-opt", "no-new-privileges",
]


def docker_run(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "run", *HARDENED, *args], capture_output=True, text=True, timeout=timeout)


def make_job(tmp_path: Path, data: bytes, name: str) -> Path:
    tmp_path.chmod(0o777)
    (tmp_path / "input").write_bytes(data)
    (tmp_path / "meta.json").write_text(json.dumps({
        "job_id": "a1b2c3d4e5f6", "original_name": name, "display_name": name,
        "claimed_ext": name.rsplit(".", 1)[-1],
    }), encoding="utf-8")
    return tmp_path


def test_dependencies_import():
    r = docker_run(IMAGE, "python", "-I", "-c",
                   "import magic, yara, oletools.olevba, pikepdf, docx, openpyxl;"
                   "print(magic.from_buffer(b'%PDF-1.4', mime=True))")
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "application/pdf"


def test_runs_as_uid_1000_without_secrets():
    r = docker_run(IMAGE, "sh", "-c", "id -u; env")
    assert r.returncode == 0, r.stderr
    lines = r.stdout.splitlines()
    assert lines[0] == "1000"
    assert not [l for l in lines if any(k in l for k in ("API_KEY", "TOKEN", "SECRET", "PASSWORD"))]


def test_no_network():
    r = docker_run(IMAGE, "python", "-I", "-c",
                   "import socket; socket.create_connection(('1.1.1.1', 53), timeout=3)")
    assert r.returncode != 0


def test_code_is_read_only_for_sandbox_user():
    r = docker_run(IMAGE, "sh", "-c", "touch /app/analyze.py")
    assert r.returncode != 0


def test_corrupt_file_gives_parse_error_and_job_completes(tmp_path):
    job = make_job(tmp_path, b"PK\x03\x04 broken zip \x00\xff" * 10, "report.docx")
    r = docker_run("-v", f"{job}:/job:rw", "-v", f"{PROBE}:/app/analyzers/office.py:ro", IMAGE)
    assert r.returncode == 0, r.stderr

    ev = Evidence.model_validate_json((job / "evidence.json").read_text(encoding="utf-8"))
    assert ev.job_id == "a1b2c3d4e5f6"
    errors = [f for f in ev.findings if f.id == "PARSE_ERROR"]
    assert [f.location for f in errors] == ["office"]
    assert "office" not in ev.checks_run and "filetype" in ev.checks_run


def test_default_command_writes_evidence(tmp_path):
    job = make_job(tmp_path, b"%PDF-1.4\n%%EOF\n", "a.pdf")
    r = docker_run("-v", f"{job}:/job:rw", IMAGE)
    assert r.returncode == 0, r.stderr
    Evidence.model_validate_json((job / "evidence.json").read_text(encoding="utf-8"))


def test_hanging_check_times_out_in_container(tmp_path):
    job = make_job(tmp_path, b"x", "a.txt")
    code = (
        "import sys, time; sys.argv=['a','/job/input','/job/evidence.json'];"
        "sys.path.insert(0,'/app'); import analyze;"
        "ctx=analyze.build_context(analyze.Path('/job/input'));"
        "f,c,e=analyze.run_checks(ctx,[('pdf',lambda c: time.sleep(5))],per_check=0.5);"
        "print(f[0]['id'], f[0]['detail'])"
    )
    r = docker_run("-v", f"{job}:/job:rw", IMAGE, "python", "-I", "-c", code)
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("PARSE_ERROR") and "CheckTimeout" in r.stdout


# File type check with real libmagic (issue #17, specs.md 10 items 1-2).
@pytest.mark.parametrize("data,name,expected", [
    (b"Quarterly report\nTotal: 100\n", "report.pdf", {"TYPE_MISMATCH"}),
    (b"Invoice text only\n", "invoice.pdf.exe", {"DOUBLE_EXTENSION", "TYPE_MISMATCH"}),
    (b"#!/bin/sh\necho hi\n", "notes.txt", {"EXECUTABLE_CONTENT"}),
    (b"%PDF-1.4\n%%EOF\n", "ok.pdf", set()),
])
def test_filetype_check_in_container(tmp_path, data, name, expected):
    job = make_job(tmp_path, data, name)
    r = docker_run("-v", f"{job}:/job:rw", IMAGE)
    assert r.returncode == 0, r.stderr
    ev = Evidence.model_validate_json((job / "evidence.json").read_text(encoding="utf-8"))
    assert "filetype" in ev.checks_run, ev.errors
    assert {f.id for f in ev.findings} == expected
    assert ev.file.detected_mime
