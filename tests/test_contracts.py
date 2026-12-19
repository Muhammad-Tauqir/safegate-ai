"""The sample payloads in docs/contracts/ must always match the frozen models."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.findings import FINDINGS, is_known, lookup
from app.models import SNIPPET_MAX, Evidence, Finding, ScanResult

CONTRACTS = Path(__file__).resolve().parent.parent / "docs" / "contracts"


def load(name: str) -> dict:
    return json.loads((CONTRACTS / name).read_text(encoding="utf-8"))


def test_evidence_sample_is_valid():
    ev = Evidence.model_validate(load("evidence.file.json"))
    assert all(is_known(f.id) for f in ev.findings)


@pytest.mark.parametrize("name,scan_type", [
    ("scanresult.file.json", "file"),
    ("scanresult.url.json", "url"),
    ("scanresult.text.json", "text"),
])
def test_scanresult_samples_are_valid(name, scan_type):
    res = ScanResult.model_validate(load(name))
    assert res.type == scan_type
    for f in res.findings:
        spec = lookup(f.id)
        assert spec is not None, f"unknown finding id {f.id}"
        assert f.category == spec.category, f"{f.id} category should be {spec.category}"


@pytest.mark.parametrize("name,block", [
    ("scanresult.file.json", "disarm"),
    ("scanresult.file.json", "file"),
    ("scanresult.url.json", "url"),
    ("scanresult.text.json", "text"),
])
def test_required_block_cannot_be_null(name, block):
    data = load(name)
    data[block] = None
    with pytest.raises(ValidationError, match=f"'{block}' is required"):
        ScanResult.model_validate(data)


def test_foreign_block_must_be_null():
    data = load("scanresult.url.json")
    data["disarm"] = {"available": False}
    with pytest.raises(ValidationError, match="'disarm' must be null"):
        ScanResult.model_validate(data)


def test_unknown_field_rejected():
    data = load("scanresult.text.json")
    data["is_safe"] = True
    with pytest.raises(ValidationError):
        ScanResult.model_validate(data)


def test_never_safe_verdict():
    data = load("scanresult.text.json")
    data["verdict"] = "SAFE"
    with pytest.raises(ValidationError):
        ScanResult.model_validate(data)


def test_snippet_truncated():
    f = Finding(id="PROMPT_INJECTION", category="injection", severity="high",
                title="t", detail="d", snippet="x" * 500)
    assert len(f.snippet) == SNIPPET_MAX


def test_prefix_ids():
    assert lookup("YARA_MATCH:eicar_test").category == "yara"
    assert not is_known("YARA_MATCH:")
    assert not is_known("NOT_A_FINDING")


def test_catalog_severities_are_valid():
    allowed = {"critical", "high", "medium", "low", "info"}
    assert all(spec.severity in allowed for spec in FINDINGS.values())
