"""scripts/build_testdata.py: the risky test set and its ground truth (issue #41).

Building needs python-docx and pikepdf; those tests skip without them. The full
build + check (libmagic, oletools) runs in the sandbox image:
    docker run --rm -v "$PWD":/repo -w /repo safegate-sandbox:latest python scripts/build_testdata.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from app.findings import is_known

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_testdata as bt  # noqa: E402


def test_fifteen_risky_samples_with_unique_names():
    assert len(bt.RISKY) == 15
    names = [s.name for s in bt.RISKY + bt.DEMO]
    assert len(names) == len(set(names))
    assert len({s.technique for s in bt.RISKY}) == 15


def test_required_findings_are_canonical_ids():
    for s in bt.RISKY + bt.DEMO:
        assert s.required, s.name
        for fid in s.required:
            assert is_known(fid), f"{s.name}: {fid} is not in app/findings.py"


def test_input_modes():
    modes = {s.name: s.input_mode for s in bt.RISKY}
    assert set(modes.values()) <= {"file", "message", "link"}
    assert modes["scam_message.txt"] == "message"
    assert modes["lookalike_link.txt"] == "link"


def test_committed_expected_json_matches_the_sample_table():
    committed = json.loads(bt.EXPECTED.read_text(encoding="utf-8"))
    assert committed == bt.expected_json(), "run scripts/build_testdata.py and commit testdata/expected.json"


def test_only_templates_are_hand_made():
    assert {s.name for s in bt.RISKY if s.build is None} == {"macro_autoopen.docm", "macro_shell_keyword.docm"}


def test_accept_stronger_maps_known_ids():
    for weaker, stronger in bt.ACCEPT_STRONGER.items():
        assert is_known(weaker) and all(is_known(s) for s in stronger)


@pytest.mark.parametrize("name", ["macro_autoopen.docm", "macro_shell_keyword.docm"])
def test_templates_carry_no_personal_author(name):
    import re
    import zipfile

    path = bt.TEMPLATES / name
    assert path.is_file(), f"{name} missing from testdata/risky/templates/"
    core = zipfile.ZipFile(path).read("docProps/core.xml").decode("utf-8")
    for tag in ("dc:creator", "cp:lastModifiedBy"):
        m = re.search(rf"<{tag}>([^<]*)</{tag}>", core)
        assert m is None or m.group(1) in {"", "SafeGate test data"}, f"{name}: {tag} = {m.group(1)!r}"


def test_script_never_holds_the_eicar_marker_whole():
    source = (ROOT / "scripts" / "build_testdata.py").read_text(encoding="utf-8")
    assert bt.EICAR_MARKER not in source
    assert bt.EICAR_MARKER == "EICAR-" + "STANDARD-ANTIVIRUS-TEST-FILE"


def test_plain_builders_hold_their_triggers():
    assert bt.build_report_pdf().startswith(b"#!/bin/sh")
    assert bt.EICAR_MARKER.encode() in bt.build_eicar_txt()
    assert bt.EICAR_FULL_PREFIX.encode() not in bt.build_eicar_txt()
    assert all(c in bt.build_zero_width_txt().decode() for c in bt.ZERO_WIDTH)
    assert bt.build_invoice_demo().startswith(b"MZ")


@pytest.fixture
def built(tmp_path, monkeypatch):
    pytest.importorskip("docx")
    pytest.importorskip("pikepdf")
    monkeypatch.setattr(bt, "GENERATED", tmp_path / "generated")
    monkeypatch.setattr(bt, "TEMPLATES", tmp_path / "templates")
    missing = bt.build_all()
    assert set(missing) == {"macro_autoopen.docm", "macro_shell_keyword.docm"}
    return tmp_path / "generated"


def test_build_is_deterministic(built):
    first = {p.name: p.read_bytes() for p in built.iterdir()}
    bt.build_all()
    assert first == {p.name: p.read_bytes() for p in built.iterdir()}
    assert len(first) == 14


NEEDS_ONLY_DOCX_PIKEPDF = [
    "eicar.txt", "hidden_white.docx", "hidden_tiny.docx", "zero_width.txt",
    "metadata_injection.docx", "pdf_openaction_js.pdf", "pdf_embedded.pdf",
    "urdu_injection.docx", "comments_injection.docx", "scam_message.txt", "lookalike_link.txt",
]


@pytest.mark.parametrize("name", NEEDS_ONLY_DOCX_PIKEPDF)
def test_generated_file_holds_its_trigger(built, name):
    sample = next(s for s in bt.RISKY if s.name == name)
    assert bt._check(sample, bt.sample_path(sample)) is None


@pytest.mark.parametrize("name", ["report.pdf", "invoice.pdf.exe", "Invoice.pdf"])
def test_libmagic_sees_the_real_type(built, name):
    pytest.importorskip("magic")
    sample = next(s for s in bt.RISKY + bt.DEMO if s.name == name)
    assert bt._check(sample, bt.sample_path(sample)) is None
