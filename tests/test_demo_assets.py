"""Demo inputs and script for issue #57 (specs.md 17)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "testdata" / "demo"
sys.path.insert(0, str(ROOT / "scripts"))

import build_testdata as bt  # noqa: E402


def test_demo_folder_has_every_script_input():
    for name in ("Invoice.pdf", "hidden_white.docx", "scam_link.txt", "scam_message.txt", "README.md"):
        assert (DEMO / name).is_file(), f"testdata/demo/{name} missing"


def test_demo_text_inputs_match_the_testdata_builder():
    assert (DEMO / "scam_message.txt").read_bytes() == bt.build_scam_message_txt()
    assert (DEMO / "scam_link.txt").read_text(encoding="utf-8").strip() == "https://jazzcassh.com.pk/verify"


def test_demo_pdf_and_docx_hold_their_triggers():
    assert (DEMO / "Invoice.pdf").read_bytes() == bt.build_invoice_demo()
    pytest.importorskip("docx")
    sample = next(s for s in bt.RISKY if s.name == "hidden_white.docx")
    assert bt._check(sample, DEMO / "hidden_white.docx") is None


def test_demo_script_covers_the_three_minute_outline():
    script = (ROOT / "docs" / "demo_script.md").read_text(encoding="utf-8")
    for marker in ("0:00–0:30", "0:30–1:00", "1:00–1:30", "1:30–2:00", "2:00–2:30", "2:30–3:00",
                   "Presenter", "Operator", "hidden_white.docx", "Invoice.pdf",
                   "scam_message.txt", "Run Round", "AUTO_ACCEPT_RULES=true",
                   "python scripts/prewarm.py", "Dry-run log"):
        assert marker in script, marker
    # The scoreboard live round needs 13 samples to include RT_URDU_INJECTION.
    assert "`13`" in script


def test_fallback_plan_covers_server_llm_download_scoreboard_and_whatsapp():
    fallback = (ROOT / "docs" / "demo_fallback.md").read_text(encoding="utf-8")
    for marker in ("Local fallback server", "LLM slow", "Cleaned download fails",
                   "Scoreboard round", "WhatsApp / Twilio fails", "Backup clips",
                   "hidden_white.cleaned.docx", "AUTO_ACCEPT_RULES=true"):
        assert marker in fallback, marker
