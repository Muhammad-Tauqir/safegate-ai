"""Issues #34, #35, #36: the pages are served and follow the UI rules (specs.md 8.18)."""

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app

STATIC = Path(__file__).resolve().parent.parent / "app" / "static"
client = TestClient(create_app())


TEXT_ASSETS = {".html", ".js", ".css"}


@pytest.mark.parametrize("path", ["/", "/result.html", "/scoreboard.html", "/app.js", "/app.css", "/logo.png"])
def test_pages_are_served(path):
    assert client.get(path).status_code == 200


def test_scan_data_is_never_inserted_as_html():
    # Snippets and names come from hostile files: textContent only.
    for f in STATIC.glob("*.*"):
        if f.suffix not in TEXT_ASSETS:
            continue
        text = f.read_text(encoding="utf-8")
        assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write", text), f.name


def test_never_says_safe_and_never_green():
    for f in STATIC.glob("*.*"):
        if f.suffix not in TEXT_ASSETS:
            continue
        text = f.read_text(encoding="utf-8")
        assert not re.search(r"\bsafe\b", text, re.IGNORECASE), f.name
        assert "محفوظ ہے" not in text, f.name
        assert not re.search(r"#(0f9d58|34a853|1e8e3e|188038|00ff00|008000)\b|\bgreen\b", text, re.IGNORECASE), f.name


def test_verdict_colours_from_spec():
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    for colour in ("#D93025", "#F29900", "#5F6368"):
        assert colour in css


def test_urdu_rtl_and_nastaliq_font():
    # #36: dir="rtl" for Urdu, bundled Noto Nastaliq Urdu with a fallback stack.
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert 'document.documentElement.dir = lang === "ur" ? "rtl" : "ltr"' in js
    result = (STATIC / "result.html").read_text(encoding="utf-8")
    assert 'const exDir = ex.language === "ur" ? "rtl" : "ltr"' in result
    assert '{ dir: exDir' in result
    for name in ("index.html", "result.html"):
        html = (STATIC / name).read_text(encoding="utf-8")
        assert 'document.documentElement.dir = "rtl"' in html, name
        assert "fonts.googleapis.com" not in html, name
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    assert '@font-face' in css and 'font-family: "Noto Nastaliq Urdu"' in css
    assert 'url("/fonts/NotoNastaliqUrdu-arabic.woff2")' in css
    for fallback in ("Geeza Pro", "Urdu Typesetting", "Jameel Noori Nastaleeq", "serif"):
        assert fallback in css
    assert client.get("/fonts/NotoNastaliqUrdu-arabic.woff2").status_code == 200


def test_pdf_flatten_toggle_is_wired_in_result_page():
    result = (STATIC / "result.html").read_text(encoding="utf-8")
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "flatten-toggle" in result and "?flatten=1" in result
    assert "flatten_pdf" in result and "flatten_pdf" in js


def test_scoreboard_page_has_controls_charts_and_rules_table():
    html = (STATIC / "scoreboard.html").read_text(encoding="utf-8")
    for needed in ("sb-run", "sb-progress", "sb-line", "sb-bars", "sb-rules",
                   "/api/redteam/round", "/api/redteam/scoreboard", "X-Admin-Token"):
        assert needed in html, needed
    # No external chart CDN: the page must work offline and under the read-only prod setup.
    assert "https://" not in html and "cdn" not in html.lower()
    assert 'src="http' not in html


def test_every_string_has_urdu():
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    en = js[js.index("en: {"):js.index("ur: {")]
    ur = js[js.index("ur: {"):]
    keys = lambda block: set(re.findall(r"\b([a-z_A-Z]+):\s*\"", block))
    assert keys(en) - keys(ur) == set()
