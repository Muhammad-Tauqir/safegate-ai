"""Deck artifact for issue #51: 12 slides, all members, accurate claims, no flattened-only slides."""

from __future__ import annotations

import html
import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DECK = ROOT / "docs" / "SafeGate_AI_Hackathon_Presentation.pptx"


def _slide_texts() -> list[str]:
    with zipfile.ZipFile(DECK) as z:
        names = sorted(
            (n for n in z.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)),
            key=lambda n: int(re.search(r"(\d+)", n).group(1)),
        )
        return [" ".join(html.unescape(t) for t in re.findall(r"<a:t>(.*?)</a:t>", z.read(n).decode("utf-8"))) for n in names]


def test_deck_exists_with_twelve_slides():
    assert DECK.is_file() and DECK.stat().st_size > 100_000
    assert len(_slide_texts()) == 12


def test_deck_covers_the_prd_outline_and_all_team_members():
    all_text = "\n".join(_slide_texts())
    for member in ("Muhammad Tauqir", "Alishba Shahwaiz", "Hadiqa Jalal",
                   "Aqsa Saeed", "Hashir Siddiqi", "Muhammad Kashif"):
        assert member in all_text, f"{member} missing from slide deck"
    for heading in ("One forwarded file", "A quarantine before you open it",
                    "How it works", "Three AI agents", "High-level architecture",
                    "Built for a weekend", "Demo — from upload",
                    "measurable detection", "Lean to run", "speaks people",
                    "Team & thank you"):
        assert heading in all_text, heading


def test_deck_does_not_repeat_unverified_claims():
    all_text = "\n".join(_slide_texts())
    for stale in ("Tesseract", "Chart.js", "100% reliable", "hallucination-free", "Render"):
        assert stale not in all_text, f"stale/unverified claim in deck: {stale}"


def test_deck_is_editable_not_one_image_per_slide():
    with zipfile.ZipFile(DECK) as z:
        for i in range(1, 13):
            xml = z.read(f"ppt/slides/slide{i}.xml").decode("utf-8")
            assert "<a:t>" in xml, f"slide {i} has no editable text"
