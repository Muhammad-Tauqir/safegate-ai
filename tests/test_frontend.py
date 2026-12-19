"""Issues #34, #35: the pages are served and follow the UI rules (specs.md 8.18)."""

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app

STATIC = Path(__file__).resolve().parent.parent / "app" / "static"
client = TestClient(create_app())


@pytest.mark.parametrize("path", ["/", "/result.html", "/app.js", "/app.css"])
def test_pages_are_served(path):
    assert client.get(path).status_code == 200


def test_scan_data_is_never_inserted_as_html():
    # Snippets and names come from hostile files: textContent only.
    for f in STATIC.glob("*.*"):
        text = f.read_text(encoding="utf-8")
        assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write", text), f.name


def test_never_says_safe_and_never_green():
    for f in STATIC.glob("*.*"):
        text = f.read_text(encoding="utf-8")
        assert not re.search(r"\bsafe\b", text, re.IGNORECASE), f.name
        assert "محفوظ ہے" not in text, f.name
        assert not re.search(r"#(0f9d58|34a853|1e8e3e|188038|00ff00|008000)\b|\bgreen\b", text, re.IGNORECASE), f.name


def test_verdict_colours_from_spec():
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    for colour in ("#D93025", "#F29900", "#5F6368"):
        assert colour in css


def test_every_string_has_urdu():
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    en = js[js.index("en: {"):js.index("ur: {")]
    ur = js[js.index("ur: {"):]
    keys = lambda block: set(re.findall(r"\b([a-z_A-Z]+):\s*\"", block))
    assert keys(en) - keys(ur) == set()
