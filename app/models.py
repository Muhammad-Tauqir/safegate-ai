"""Integration contract: Evidence JSON (sandbox -> app) and ScanResult (API response).

Frozen for the hackathon (specs.md 6.1-6.5, issue #2). Anyone changing a field here
must tell the team. Sample payloads live in docs/contracts/ and are checked by
tests/test_contracts.py.

DB tables (specs.md 6.4) are added to this module by issue #8.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SNIPPET_MAX = 80
DISCLAIMER = "No scanner is perfect. 'No threats found' does not guarantee safety."


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class Verdict(str, Enum):
    HIGH_RISK = "HIGH_RISK"
    SUSPICIOUS = "SUSPICIOUS"
    NO_THREATS_FOUND = "NO_THREATS_FOUND"


class ScanType(str, Enum):
    file = "file"
    url = "url"
    text = "text"


class Language(str, Enum):
    en = "en"
    ur = "ur"


class ExplanationSource(str, Enum):
    llm = "llm"
    template = "template"


class _Contract(BaseModel):
    # Unknown keys are rejected so contract drift fails loudly in tests and dev.
    model_config = ConfigDict(extra="forbid", use_enum_values=True)


# --- Evidence JSON (6.1) -----------------------------------------------------


class Finding(_Contract):
    id: str = Field(description="Canonical ID from app/findings.py, e.g. TYPE_MISMATCH")
    category: str
    severity: Severity
    title: str
    detail: str
    location: str | None = None
    snippet: str | None = Field(
        default=None,
        description=f"Untrusted text, max {SNIPPET_MAX} chars, invisible chars shown as <U+200B>",
    )
    count: int = Field(default=1, ge=1, description="Occurrences merged by the scorer's dedup")

    @field_validator("snippet")
    @classmethod
    def _truncate_snippet(cls, v: str | None) -> str | None:
        # The sandbox truncates already; this is a second guard before anything reaches the LLM.
        if v is not None and len(v) > SNIPPET_MAX:
            return v[: SNIPPET_MAX - 1] + "…"
        return v


class FileInfo(_Contract):
    name: str = Field(description="Original file name, sanitized for display")
    size: int = Field(ge=0)
    sha256: str
    claimed_ext: str | None = None
    detected_mime: str | None = None
    detected_ext: str | None = None


class Evidence(_Contract):
    job_id: str
    file: FileInfo
    findings: list[Finding] = []
    checks_run: list[str] = []
    errors: list[str] = []


# --- ScanResult (6.3) --------------------------------------------------------


class Explanation(_Contract):
    language: Language
    summary: str
    reasons: list[str]
    actions: list[str]
    source: ExplanationSource


class DisarmInfo(_Contract):
    available: bool
    removed: list[str] = []
    rescan_verdict: Verdict | None = None
    download_url: str | None = None
    note: str | None = Field(
        default=None,
        description="Why no cleaned copy, e.g. 'Legacy .doc: convert to DOCX' or 'Program: delete it'",
    )


class UrlInfo(_Contract):
    input: str = Field(description="URL as submitted")
    final: str | None = Field(default=None, description="After following redirects (max 5 hops)")
    registered_domain: str | None = None
    redirects: list[str] = Field(default=[], description="Each hop, in order")


class TextInfo(_Contract):
    length: int = Field(ge=0)
    urls_found: list[str] = []


class ScanResult(_Contract):
    job_id: str
    type: ScanType
    verdict: Verdict
    score: int = Field(ge=0, le=100)
    findings: list[Finding] = []
    explanation: Explanation
    file: FileInfo | None = None
    url: UrlInfo | None = None
    text: TextInfo | None = None
    disarm: DisarmInfo | None = None
    checks_run: list[str] = []
    created_at: datetime
    disclaimer: str = DISCLAIMER

    @model_validator(mode="after")
    def _blocks_match_type(self) -> ScanResult:
        """Which blocks are filled for each scan type (specs.md 6.5)."""
        t = self.type
        expected = {
            "file": t == ScanType.file.value,
            "url": t == ScanType.url.value,
            "text": t == ScanType.text.value,
            "disarm": t == ScanType.file.value,
        }
        for block, must_be_set in expected.items():
            is_set = getattr(self, block) is not None
            if is_set != must_be_set:
                state = "is required" if must_be_set else "must be null"
                raise ValueError(f"'{block}' {state} when type={t}")
        return self


class ApiErrorBody(_Contract):
    error: str = Field(description="Machine code, e.g. file_too_large")
    message: str = Field(description="Human text, safe to show to the user")
