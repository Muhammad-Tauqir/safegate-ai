"""Screenshot assets for issue #56: all expected PNGs exist and are real PNGs."""

from __future__ import annotations

import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "docs" / "screenshots"
EXPECTED = [
    "home.png", "result_en.png", "result_ur.png", "cleaned_download.png",
    "scoreboard.png", "whatsapp_reply.png",
]


def _png_size(path: Path) -> tuple[int, int]:
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n", f"{path.name} is not a PNG"
    return struct.unpack(">II", data[16:24])


def test_all_share_screenshots_exist_and_are_non_trivial():
    for name in EXPECTED:
        p = SHOTS / name
        assert p.is_file() and p.stat().st_size > 5_000, name
        w, h = _png_size(p)
        assert w >= 400 and h >= 200, (name, w, h)


def test_screenshot_readme_explains_every_file():
    readme = (SHOTS / "README.md").read_text(encoding="utf-8")
    for name in EXPECTED:
        assert name in readme, name
    assert "Anyone with the link can view" in readme
    assert "Rendered preview" in readme  # honest note for whatsapp_reply.png
    assert (ROOT / "docs" / "submission_bundle.md").is_file()
