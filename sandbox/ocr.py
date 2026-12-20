"""OCR one image inside the sandbox (specs.md 8.7/8.17, PRD F-IN-4; issue #40).

    python -I /app/ocr.py /job/input /job/ocr.txt

Reads the uploaded image with Pillow, runs Tesseract with the English and Urdu
language packs, and writes the extracted text to the output path. The app turns that
text into the normal message/scam analysis (orchestrator.scan_text), so no file
evidence contract changes are needed.

Limits: 25 megapixels, downscale to 2400 px on the long side, OCR timeout 15 s,
output capped at 5000 characters. Exit codes: 0 text file written (even if empty),
1 OCR failed, 2 bad arguments or missing input. Runs hardened with no network, as uid
1000, on a read-only root; only /job (and /tmp) are writable.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

MAX_PIXELS = 25_000_000
MAX_SIDE = 2400
OCR_TIMEOUT_S = 15
MAX_CHARS = 5000


def ocr_file(input_path: Path) -> str:
    from PIL import Image, ImageOps
    import pytesseract

    with Image.open(input_path) as im:
        if im.width * im.height > MAX_PIXELS:
            raise ValueError("image is too large to OCR safely")
        im.load()
        im = ImageOps.exif_transpose(im)
        if max(im.size) > MAX_SIDE:
            im.thumbnail((MAX_SIDE, MAX_SIDE))
        if im.mode not in ("L", "RGB"):
            im = im.convert("L")
        elif im.mode == "RGB":
            im = im.convert("L")
        im = ImageOps.autocontrast(im)
        try:
            raw = pytesseract.image_to_string(im, lang="eng+urd", timeout=OCR_TIMEOUT_S)
        except pytesseract.TesseractError as exc:
            # Keep only the exception type: its text may quote hostile image metadata.
            raise RuntimeError(type(exc).__name__) from exc
    lines = [line.strip() for line in raw.splitlines()]
    text = "\n".join(line for line in lines if line)
    return text[:MAX_CHARS]


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: ocr.py <input> <output>", file=sys.stderr)
        return 2
    input_path, output_path = Path(argv[1]), Path(argv[2])
    if not input_path.is_file():
        print(f"ocr.py: input not found: {input_path}", file=sys.stderr)
        return 2
    try:
        text = ocr_file(input_path)
    except Exception as exc:  # noqa: BLE001 - never leak untrusted data in logs
        print(f"ocr.py: failed: {type(exc).__name__}: {str(exc)[:200]}", file=sys.stderr)
        return 1
    tmp = output_path.with_name(output_path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, output_path)
    print(f"ocr.py: wrote {len(text)} characters", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
