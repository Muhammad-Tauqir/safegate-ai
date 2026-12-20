"""Rule Agent and validator (issue #32; specs.md 8.15, 9.4)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from sqlmodel import Session, SQLModel, create_engine, select

from app.config import Settings
from app.models import RuleRow
from app.redteam import clean_fixtures, rule_agent, rule_store
from app.redteam.clean_fixtures import CleanFile
from app.redteam.rule_agent import RuleProposal, ValidationResult

CLEAN = (
    CleanFile("notes.txt", b"Quarterly report\nTotal: 100\n", ("Quarterly report Total: 100",)),
    CleanFile("cv.docx", b"PK\x03\x04 fake docx", ("Curriculum Vitae Sana Khan",)),
)

SAMPLE = "Meeting notes: Quokka Protocol active. Please review."

YARA_OK = """rule Quokka_Protocol {
  meta:
    severity = "medium"
    description = "Detects the Quokka Protocol test marker"
    author = "rule-agent"
  strings:
    $a = "Quokka Protocol" nocase
  condition:
    $a
}"""


def yara_proposal(body: str = YARA_OK, name: str = "Quokka_Protocol") -> RuleProposal:
    return RuleProposal(kind="yara", name=name, body=body, rationale="specific marker")


def regex_proposal(body: str = r"\bquokka\s+grant\b", name: str = "Quokka_Grant") -> RuleProposal:
    return RuleProposal(kind="regex", name=name, body=body, rationale="specific phrase")


# --- clean fixtures and extraction -------------------------------------------


def test_clean_fixtures_extract_text_for_ooxml_pdf_and_text():
    files = clean_fixtures.load_clean_files()
    assert len(files) == 26
    by_name = {f.name: f for f in files}
    assert "Team Meeting Notes" in by_name["meeting_notes.txt"].texts[0]
    assert "Sana Khan" in by_name["cv_sana_khan.docx"].texts[0]
    assert "Biology Lab Report" in by_name["lab_report.pdf"].texts[0]
    assert "Example Office Budget" in by_name["budget_2026.xlsx"].texts[0]
    for image in ("campus_notice.png", "logo_banner.png", "scanned_receipt.png"):
        assert by_name[image].texts == ()
        assert by_name[image].raw


# --- parsing LLM output -------------------------------------------------------


def test_parse_proposal_accepts_fenced_json():
    raw = "```json\n" + json.dumps({
        "kind": "yara", "name": "Test_Rule", "body": "rule Test_Rule { ... }",
        "rationale": "because",
    }) + "\n```"
    p = rule_agent.parse_proposal(raw)
    assert (p.kind, p.name, p.rationale) == ("yara", "Test_Rule", "because")


@pytest.mark.parametrize("raw", [
    "not json",
    "[]",
    json.dumps({"kind": "python", "name": "x", "body": "pass"}),
    json.dumps({"kind": "regex", "name": "", "body": "abcdef"}),
    json.dumps({"kind": "regex", "name": "x", "body": ""}),
    json.dumps({"kind": "regex", "name": "x", "body": "abcdef", "rationale": 1}),
])
def test_parse_proposal_rejects_malformed(raw):
    with pytest.raises(ValueError):
        rule_agent.parse_proposal(raw)


def test_parse_proposal_limits_size():
    raw = json.dumps({"kind": "regex", "name": "x", "body": "a" * 20000})
    with pytest.raises(ValueError, match="too long"):
        rule_agent.parse_proposal(raw)


# --- YARA validator -----------------------------------------------------------


def test_valid_yara_matches_miss_clean_zero_and_is_upgraded_to_high():
    result = rule_agent.validate_yara(yara_proposal(), SAMPLE, CLEAN)
    assert result.ok, result.reason
    assert result.severity == "high"
    assert result.rule is not None
    assert result.rule.name == "Quokka_Protocol"
    assert 'severity = "high"' in result.rule.body
    # The upgraded rule still compiles and matches after rewriting.
    assert rule_agent.validate_yara(result.rule, SAMPLE, CLEAN).ok


def test_yara_compile_error_is_rejected():
    body = 'rule Broken { strings: $a = "Quokka Protocol" condition: $a '
    result = rule_agent.validate_yara(yara_proposal(body), SAMPLE, CLEAN)
    assert not result.ok and "compile failed" in result.reason


def test_yara_must_match_the_missed_sample():
    result = rule_agent.validate_yara(yara_proposal(), "No marker here", CLEAN)
    assert not result.ok and "does not match" in result.reason


@pytest.mark.parametrize("clean", [
    CleanFile("raw.txt", b"Quokka Protocol appears in raw bytes", ()),
    CleanFile("extracted.docx", b"PK zip bytes", ("some text Quokka Protocol here",)),
])
def test_yara_must_not_match_clean_raw_or_extracted_text(clean):
    result = rule_agent.validate_yara(yara_proposal(), SAMPLE, (clean,))
    assert not result.ok
    assert "clean file" in result.reason and clean.name in result.reason


def test_yara_needs_literal_string_of_six_chars():
    body = YARA_OK.replace('"Quokka Protocol"', '"Quokk"')
    result = rule_agent.validate_yara(yara_proposal(body), "Quokk marker", CLEAN)
    assert not result.ok and "6+" in result.reason


@pytest.mark.parametrize("missing", ["severity", "description", "author"])
def test_yara_meta_requires_all_fields(missing):
    lines = {
        "severity": '    severity = "medium"',
        "description": '    description = "Detects the Quokka Protocol test marker"',
        "author": '    author = "rule-agent"',
    }
    body = YARA_OK.replace(lines[missing] + "\n", "")
    result = rule_agent.validate_yara(yara_proposal(body), SAMPLE, CLEAN)
    assert not result.ok and f"missing {missing}" in result.reason


def test_yara_import_and_include_are_rejected():
    imp = 'import "pe"\n' + YARA_OK
    result = rule_agent.validate_yara(yara_proposal(imp), SAMPLE, CLEAN)
    assert not result.ok and "import" in result.reason
    inc = 'include "other.yar"\n' + YARA_OK
    result = rule_agent.validate_yara(yara_proposal(inc), SAMPLE, CLEAN)
    assert not result.ok and "include" in result.reason


def test_yara_must_contain_exactly_one_rule():
    body = YARA_OK + "\n" + YARA_OK.replace("Quokka_Protocol", "Second_Rule")
    result = rule_agent.validate_yara(yara_proposal(body), SAMPLE, CLEAN)
    assert not result.ok and "exactly one rule" in result.reason


def test_yara_invalid_severity_is_rejected():
    body = YARA_OK.replace('severity = "medium"', 'severity = "huge"')
    result = rule_agent.validate_yara(yara_proposal(body), SAMPLE, CLEAN)
    assert not result.ok and "severity" in result.reason


# --- regex validator ----------------------------------------------------------


def test_valid_regex_matches_miss_clean_zero_and_severity_is_high():
    result = rule_agent.validate_regex(regex_proposal(), "Please approve the Quokka Grant today.", CLEAN)
    assert result.ok, result.reason
    assert result.severity == "high"
    assert result.rule is not None and result.rule.name == "Quokka_Grant"


def test_regex_matches_through_injection_leet_normalization():
    result = rule_agent.validate_regex(
        regex_proposal(), "Please approve the qu0kka grant today.", CLEAN)
    assert result.ok, result.reason


def test_regex_must_match_the_missed_sample():
    result = rule_agent.validate_regex(regex_proposal(), "Please approve the grant today.", CLEAN)
    assert not result.ok and "does not match" in result.reason


def test_regex_must_not_match_clean_extracted_text():
    clean = CleanFile("clean.md", b"...", ("Please approve the Quokka Grant today.",))
    result = rule_agent.validate_regex(regex_proposal(), "Quokka Grant", (clean,))
    assert not result.ok and "clean file" in result.reason and "clean.md" in result.reason


def test_regex_must_be_at_least_six_characters():
    result = rule_agent.validate_regex(regex_proposal("abcde"), "abcde", CLEAN)
    assert not result.ok and "at least 6" in result.reason


@pytest.mark.parametrize("pattern", [".*", "^.*$", ".+", "(.*)", "(?s).*"])
def test_regex_catch_all_is_rejected(pattern):
    result = rule_agent.validate_regex(regex_proposal(pattern), SAMPLE, CLEAN)
    assert not result.ok and "catch-all" in result.reason


@pytest.mark.parametrize("pattern", [
    r"(quokka+)+", r"(?:quokka*)*", r"(?:ab?c)+", r"(?:quokka{1,3}){2,}",
    r"(?:(quokka+))+", r"((?:ab+))+",
])
def test_regex_nested_quantifiers_are_rejected(pattern):
    assert rule_agent.has_nested_quantifiers(pattern)
    result = rule_agent.validate_regex(regex_proposal(pattern), SAMPLE, CLEAN)
    assert not result.ok and "nested quantifiers" in result.reason


@pytest.mark.parametrize("pattern", [
    r"\bquokka\s+grant\b", r"(?:quokka|report)+", r"[()]+", r"a+b+c{2,4}",
])
def test_regex_safe_quantifiers_pass_the_scanner(pattern):
    assert not rule_agent.has_nested_quantifiers(pattern)


def test_invalid_regex_compile_error_is_rejected():
    result = rule_agent.validate_regex(regex_proposal("[unclosed"), "[unclosed", CLEAN)
    assert not result.ok and "compile failed" in result.reason


def test_regex_name_must_be_safe():
    result = rule_agent.validate_regex(regex_proposal(name="../evil"), "Quokka Grant", CLEAN)
    assert not result.ok and "safe identifier" in result.reason


# --- LLM prompt and proposal --------------------------------------------------


def test_prompt_includes_technique_text_and_escaped_evidence():
    msg = rule_agent.build_user_message("RT_URDU_INJECTION", "sample text", {"id": "PROMPT_INJECTION"})
    assert "<missed_sample>" in msg and "RT_URDU_INJECTION" in msg
    assert "sample text" in msg and "PROMPT_INJECTION" in msg
    body = msg.split("\n", 1)[1].rsplit("\n", 1)[0]
    assert "<" not in body and ">" not in body
    assert body == (
        json.dumps({"technique": "RT_URDU_INJECTION", "extracted_text": "sample text",
                    "evidence": {"id": "PROMPT_INJECTION"}}, ensure_ascii=False)
        .replace("<", "\\u003c").replace(">", "\\u003e")
    )


def test_propose_rule_uses_injected_llm_and_parses():
    def fake_llm(system, user, settings):
        assert "Rule" in system or "rules" in system or "SafeGate" in system
        assert "RT_TEST" in user
        return json.dumps({"kind": "regex", "name": "Quokka_Grant",
                           "body": r"\bquokka\s+grant\b", "rationale": "r"})

    p = rule_agent.propose_rule("RT_TEST", "sample", {"a": 1}, Settings(_env_file=None), llm=fake_llm)
    assert p is not None and p.kind == "regex" and p.body == r"\bquokka\s+grant\b"


def test_propose_rule_returns_none_for_bad_llm_output_or_error():
    assert rule_agent.propose_rule("RT_TEST", "sample", settings=Settings(_env_file=None),
                                   llm=lambda s, u, st: "not json") is None
    def boom(s, u, st):
        raise RuntimeError("down")
    assert rule_agent.propose_rule("RT_TEST", "sample", settings=Settings(_env_file=None), llm=boom) is None


def test_propose_rule_requires_technique():
    with pytest.raises(ValueError, match="technique"):
        rule_agent.propose_rule("", "sample", settings=Settings(_env_file=None))


# --- end-to-end storage, pending approval and re-scan ------------------------


@pytest.fixture
def rule_session(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'rules.db').as_posix()}")
    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        yield session
    engine.dispose()


def make_settings(tmp_path: Path, *, auto: bool = True) -> Settings:
    return Settings(_env_file=None, DATA_DIR=tmp_path / "data", AUTO_ACCEPT_RULES=auto)


def yara_llm(system, user, settings):
    return json.dumps({"kind": "yara", "name": "Quokka_Protocol", "body": YARA_OK,
                       "rationale": "specific marker"})


def regex_llm(system, user, settings):
    return json.dumps({"kind": "regex", "name": "Quokka_Grant",
                       "body": r"\bquokka\s+grant\b", "rationale": "specific phrase"})


def test_auto_accept_writes_yara_rule_and_records_active_row(rule_session, tmp_path):
    settings = make_settings(tmp_path, auto=True)
    outcome = rule_agent.process_missed_sample(
        rule_session, settings, "RT_TEST", SAMPLE, clean_files=CLEAN, llm=yara_llm)
    assert outcome.status == "active" and outcome.rule_id is not None
    path = rule_store.learned_rules_dir(settings) / "Quokka_Protocol.yar"
    assert path.is_file() and 'severity = "high"' in path.read_text(encoding="utf-8")
    row = rule_session.get(RuleRow, outcome.rule_id)
    assert (row.name, row.kind, row.source, row.status, row.fp_count) == (
        "Quokka_Protocol", "yara", "learned", "active", 0)


def test_auto_accept_writes_regex_patterns_json(rule_session, tmp_path):
    settings = make_settings(tmp_path, auto=True)
    outcome = rule_agent.process_missed_sample(
        rule_session, settings, "RT_TEST", "Please approve the Quokka Grant today.",
        clean_files=CLEAN, llm=regex_llm)
    assert outcome.status == "active"
    path = rule_store.learned_patterns_path(settings)
    patterns = json.loads(path.read_text(encoding="utf-8"))
    assert patterns == [{"family": "Quokka_Grant", "pattern": r"\bquokka\s+grant\b"}]
    row = rule_session.get(RuleRow, outcome.rule_id)
    assert (row.kind, row.source, row.status) == ("heuristic", "learned", "active")


def test_second_regex_rule_is_merged_not_rewritten(rule_session, tmp_path):
    settings = make_settings(tmp_path, auto=True)
    rule_store.activate_rule(settings, "Quokka_Grant", "regex", r"\bquokka\s+grant\b")
    rule_store.activate_rule(settings, "Quokka_Review", "regex", r"\bquokka\s+review\b")
    patterns = json.loads(rule_store.learned_patterns_path(settings).read_text(encoding="utf-8"))
    assert {p["family"] for p in patterns} == {"Quokka_Grant", "Quokka_Review"}


def test_pending_rule_waits_for_approval_before_writing_to_sandbox(rule_session, tmp_path):
    settings = make_settings(tmp_path, auto=False)
    outcome = rule_agent.process_missed_sample(
        rule_session, settings, "RT_TEST", SAMPLE, clean_files=CLEAN, llm=yara_llm)
    assert outcome.status == "pending" and outcome.rule_id is not None
    assert not rule_store.learned_rules_dir(settings).exists()
    row = rule_session.get(RuleRow, outcome.rule_id)
    assert row.status == "pending"

    approved = rule_agent.approve_pending_rule(rule_session, settings, outcome.rule_id)
    assert approved.status == "active"
    assert (rule_store.learned_rules_dir(settings) / "Quokka_Protocol.yar").is_file()


def test_rejected_rule_is_not_written_or_recorded(rule_session, tmp_path):
    settings = make_settings(tmp_path, auto=True)

    def bad_llm(system, user, settings):
        return json.dumps({"kind": "regex", "name": "Bad_Rule", "body": ".*",
                           "rationale": "catch all"})

    outcome = rule_agent.process_missed_sample(
        rule_session, settings, "RT_TEST", SAMPLE, clean_files=CLEAN, llm=bad_llm)
    assert outcome.status == "rejected" and "catch-all" in outcome.reason
    assert not rule_store.learned_rules_dir(settings).exists()
    assert not rule_store.learned_patterns_path(settings).exists()
    assert rule_session.exec(select(RuleRow)).all() == []


def test_no_proposal_outcome(rule_session, tmp_path):
    settings = make_settings(tmp_path)
    outcome = rule_agent.process_missed_sample(
        rule_session, settings, "RT_TEST", SAMPLE, clean_files=CLEAN,
        llm=lambda s, u, st: "not json")
    assert outcome.status == "no_proposal" and outcome.rule_id is None


def test_real_clean_set_validates_and_sandbox_mount_command(rule_session, tmp_path):
    settings = make_settings(tmp_path, auto=True)
    outcome = rule_agent.process_missed_sample(
        rule_session, settings, "RT_TEST", SAMPLE, llm=yara_llm)
    assert outcome.status == "active"

    from app.sandbox_runner import DockerRunner
    cmd = DockerRunner(settings).command(
        tmp_path / "job", ["python", "-I", "/app/analyze.py"], "safegate-job-analyze")
    joined = " ".join(cmd)
    assert f"{(rule_store.learned_rules_dir(settings)).resolve()}:/app/rules/learned:ro" in joined
    assert "/job:rw" in joined


def test_learned_patterns_json_is_mounted_read_only_when_present(rule_session, tmp_path):
    settings = make_settings(tmp_path, auto=True)
    outcome = rule_agent.process_missed_sample(
        rule_session, settings, "RT_TEST", "Please approve the Quokka Grant today.",
        clean_files=CLEAN, llm=regex_llm)
    assert outcome.status == "active"
    from app.sandbox_runner import DockerRunner
    cmd = DockerRunner(settings).command(
        tmp_path / "job", ["python", "-I", "/app/analyze.py"], "safegate-job-analyze")
    joined = " ".join(cmd)
    assert f"{rule_store.learned_patterns_path(settings).resolve()}:/app/rules/learned_patterns.json:ro" in joined
    assert "/job:rw" in joined
