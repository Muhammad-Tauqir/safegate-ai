"""Integration contract: Evidence JSON (sandbox -> app) and ScanResult (API response).

Frozen for the hackathon (specs.md 6.1-6.5, issue #2). Anyone changing a field here
must tell the team. Sample payloads live in docs/contracts/ and are checked by
tests/test_contracts.py.

DB tables (specs.md 6.4, issue #8) are at the bottom. app/db.py turns a ScanResult
into rows and back.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import JSON, Column, DateTime, TypeDecorator, UniqueConstraint
from sqlmodel import Field as DBField
from sqlmodel import SQLModel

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


class RecentScan(_Contract):
    """One row of GET /api/scans/recent (issue #9).

    Deliberately carries no job_id, file name, sha256, URL or text: a job_id is the
    download link, and the rest could identify someone's file or message.
    """

    type: ScanType
    verdict: Verdict
    score: int = Field(ge=0, le=100)
    language: Language
    findings: int = Field(ge=0, description="Number of findings (after dedup)")
    created_at: datetime


class ApiErrorBody(_Contract):
    error: str = Field(description="Machine code, e.g. file_too_large")
    message: str = Field(description="Human text, safe to show to the user")


# --- DB tables (6.4) ---------------------------------------------------------
# Plain str columns rather than enums: the Pydantic models above validate values on
# the way in and out, and SQLite has no enum type anyway.


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """Stored as naive UTC (SQLite drops offsets, and this keeps rows sortable), read back as aware UTC."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Any) -> datetime | None:
        return value.replace(tzinfo=timezone.utc) if value is not None else None


def _json_col() -> Any:
    return DBField(default=None, sa_column=Column(JSON, nullable=True))


def _time_col(index: bool = False) -> Any:
    return DBField(default_factory=utcnow, sa_column=Column(UTCDateTime, nullable=False, index=index))


class ScanRow(SQLModel, table=True):
    """One scan. The 6.4 columns, plus the JSON blocks needed to rebuild the full ScanResult
    for GET /api/scan/{job_id} and WhatsApp replies."""

    __tablename__ = "scans"

    id: int | None = DBField(default=None, primary_key=True)
    job_id: str = DBField(index=True, unique=True)
    type: str
    sha256: str | None = DBField(default=None, index=True)
    file_name: str | None = None
    verdict: str
    score: int
    language: str
    created_at: datetime = _time_col(index=True)

    explanation: dict | None = _json_col()
    disarm: dict | None = _json_col()
    checks_run: list | None = _json_col()
    file_info: dict | None = _json_col()
    url_info: dict | None = _json_col()
    text_info: dict | None = _json_col()


class FindingRow(SQLModel, table=True):
    """One finding of a scan, kept in the order the scorer returned them (by id)."""

    __tablename__ = "findings"

    id: int | None = DBField(default=None, primary_key=True)
    scan_id: int = DBField(foreign_key="scans.id", index=True)
    finding_id: str = DBField(index=True)
    category: str
    severity: str
    title: str
    detail: str
    location: str | None = None
    snippet: str | None = None
    count: int = 1


class RuleRow(SQLModel, table=True):
    __tablename__ = "rules"

    id: int | None = DBField(default=None, primary_key=True)
    name: str = DBField(index=True, unique=True)
    kind: str  # yara | heuristic
    body: str
    source: str = "base"  # base | learned
    status: str = "active"  # active | pending | rejected
    fp_count: int = 0
    created_at: datetime = _time_col()


class RuleOrigin(SQLModel, table=True):
    """The Red Team technique a learned rule was proposed for (scoreboard, issue #37).

    Kept in its own table so existing databases pick it up with create_all, without
    altering the frozen `rules` columns (specs.md 6.4).
    """

    __tablename__ = "rule_origins"

    name: str = DBField(primary_key=True)
    technique: str


class RedteamRound(SQLModel, table=True):
    __tablename__ = "redteam_rounds"

    id: int | None = DBField(default=None, primary_key=True)
    started_at: datetime = _time_col(index=True)
    samples: int = 0
    caught: int = 0
    missed: int = 0
    fp_rate: float = 0.0
    detection_rate: float = 0.0
    rules_added: int = 0


class RedteamSample(SQLModel, table=True):
    __tablename__ = "redteam_samples"

    id: int | None = DBField(default=None, primary_key=True)
    round_id: int = DBField(foreign_key="redteam_rounds.id", index=True)
    technique: str
    file_name: str
    caught: bool
    finding_ids: list | None = _json_col()


class ExplanationCacheRow(SQLModel, table=True):
    """A finished LLM explanation, keyed by (content key, language) (specs.md 8.12, issue #13).

    The content key is the file's sha256 (or a hash of a URL / message). `evidence_hash`
    pins the verdict and findings the explanation was written for: if a learned rule later
    changes what a file triggers, the old explanation no longer matches and is rewritten.
    Code: app/explain_cache.py.
    """

    __tablename__ = "explanation_cache"
    __table_args__ = (UniqueConstraint("content_key", "language"),)

    id: int | None = DBField(default=None, primary_key=True)
    content_key: str = DBField(index=True)
    language: str
    evidence_hash: str
    explanation: dict | None = _json_col()
    created_at: datetime = _time_col()


class WhoisCacheRow(SQLModel, table=True):
    """Domain creation date from WHOIS, cached for 24 h (specs.md 8.9, issue #44).

    created is None when WHOIS answered without a date; ok is False when the lookup failed.
    Code: app/link_analyzer.py.
    """

    __tablename__ = "whois_cache"

    id: int | None = DBField(default=None, primary_key=True)
    domain: str = DBField(index=True, unique=True)
    created: datetime | None = DBField(default=None, sa_column=Column(UTCDateTime, nullable=True))
    ok: bool = True
    checked_at: datetime = _time_col()
