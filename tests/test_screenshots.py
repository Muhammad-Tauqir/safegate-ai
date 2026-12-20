"""Screenshot assets for issue #56: only real captures are committed; pending ones stay documented."""

from __future__ import annotations

import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "docs" / "screenshots"
REAL_CAPTURES = ["home.png", "result_en.png", "result_ur.png", "cleaned_download.png", "whatsapp_reply.png"]
PENDING_REAL = ["scoreboard.png"]


def _png_size(path: Path) -> tuple[int, int]:
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n", f"{path.name} is not a PNG"
    return struct.unpack(">II", data[16:24])


def test_real_captures_exist_and_are_non_trivial():
    for name in REAL_CAPTURES:
        p = SHOTS / name
        assert p.is_file() and p.stat().st_size > 5_000, name
        w, h = _png_size(p)
        assert w >= 400 and h >= 200, (name, w, h)


def test_no_mock_or_seeded_screenshots_committed():
    for name in PENDING_REAL:
        assert not (SHOTS / name).exists(), f"{name} must be a real capture before it is committed"


def test_screenshot_readme_documents_real_files_and_pending_ones():
    readme = (SHOTS / "README.md").read_text(encoding="utf-8")
    for name in REAL_CAPTURES + PENDING_REAL:
        assert name in readme, name
    assert "not authentic screenshots" in readme
    assert "Real capture still needed" in readme
    assert "Anyone with the link can view" in readme
    assert (ROOT / "docs" / "submission_bundle.md").is_file()
