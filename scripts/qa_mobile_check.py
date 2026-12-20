"""Check the live site for issue #59 (NFR Mobile): HTTPS /health, pages, font, 413 on 11 MB, headers.

Run it from a laptop before the phone pass (docs/mobile_qa.md):

    python scripts/qa_mobile_check.py --base-url https://yourname.duckdns.org
    python scripts/qa_mobile_check.py --base-url https://yourname.duckdns.org --skip-upload

Stdlib only, so it runs with plain Python on any machine. Each check prints PASS or FAIL.
A FAIL means the live site does not meet the mobile checklist: open a qa-bug issue.

Exit codes: 0 when every check passes, 1 when a check fails, 2 on a bad URL argument.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

FONT_PATH = "/fonts/NotoNastaliqUrdu-arabic.woff2"
MIN_FONT_BYTES = 200_000  # the bundled file is 239,060 bytes
BIG_FILE_BYTES = 11 * 1024 * 1024  # over the 10 MB limit, under the Caddy 12 MB cap
BOUNDARY = "----safegate-qa-boundary"

# Caddy adds these (Caddyfile). Value None means "the header only has to be there".
SECURITY_HEADERS: dict[str, str | None] = {
    "Strict-Transport-Security": None,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": None,
}


@dataclass
class Result:
    name: str
    ok: bool
    detail: str


def fetch(
    method: str,
    url: str,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 90.0,
) -> tuple[int, dict[str, str], bytes]:
    """Return (status, headers, body). HTTP errors are responses; network errors raise RuntimeError."""
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise RuntimeError(f"cannot reach {url}: {reason}") from exc


def error_code(body: bytes) -> str | None:
    """The `error` field of an API error body, or None if the body is not JSON."""
    try:
        data = json.loads(body)
    except ValueError:
        return None
    return data.get("error") if isinstance(data, dict) else None


def check_health(base: str, timeout: float) -> list[Result]:
    status, _, body = fetch("GET", base + "/health", timeout=timeout)
    try:
        ok = status == 200 and json.loads(body).get("ok") is True
    except (ValueError, AttributeError):
        ok = False
    return [Result("/health over HTTPS", ok, f"HTTP {status}, body={body[:60].decode('utf-8', 'replace')!r}")]


def check_pages(base: str, timeout: float) -> list[Result]:
    out: list[Result] = []
    for path in ("/", "/result.html"):
        status, _, body = fetch("GET", base + path, timeout=timeout)
        text = body.decode("utf-8", "replace")
        viewport = 'name="viewport"' in text and "width=device-width" in text
        ok = status == 200 and viewport and "/app.css" in text
        out.append(Result(f"page {path}", ok, f"HTTP {status}, viewport={viewport}, css={'/app.css' in text}"))
    return out


def check_font(base: str, timeout: float) -> list[Result]:
    status, _, body = fetch("GET", base + FONT_PATH, timeout=timeout)
    ok = status == 200 and len(body) >= MIN_FONT_BYTES
    return [Result("Urdu font served", ok, f"HTTP {status}, {len(body):,} bytes")]


def multipart_11mb() -> bytes:
    """A multipart form with lang=en and a fake 11 MB PDF file."""
    head = (
        f"--{BOUNDARY}\r\n"
        'Content-Disposition: form-data; name="lang"\r\n\r\n'
        "en\r\n"
        f"--{BOUNDARY}\r\n"
        'Content-Disposition: form-data; name="file"; filename="big11mb.pdf"\r\n'
        "Content-Type: application/pdf\r\n\r\n"
    ).encode("ascii")
    return head + b"%PDF-1.4\n" + b"0" * BIG_FILE_BYTES + f"\r\n--{BOUNDARY}--\r\n".encode("ascii")


def check_413(base: str, timeout: float) -> list[Result]:
    data = multipart_11mb()
    headers = {"Content-Type": f"multipart/form-data; boundary={BOUNDARY}", "Content-Length": str(len(data))}
    status, _, body = fetch("POST", base + "/api/scan/file", data=data, headers=headers, timeout=timeout)
    code = error_code(body)
    ok = status == 413 and code == "file_too_large"
    return [Result("11 MB upload -> 413", ok, f"HTTP {status}, error={code!r}, sent {len(data):,} bytes")]


def check_headers(base: str, timeout: float) -> list[Result]:
    status, headers, _ = fetch("GET", base + "/", timeout=timeout)
    missing = [name for name, want in SECURITY_HEADERS.items() if headers.get(name.lower()) in (None, "")]
    wrong = [
        f"{name}={headers.get(name.lower())!r} (want {want!r})"
        for name, want in SECURITY_HEADERS.items()
        if want is not None and headers.get(name.lower(), "") != want
    ]
    ok = status == 200 and not missing and not wrong
    detail = "all present" if ok else f"missing={missing} wrong={wrong}"
    return [Result("security headers on /", ok, detail)]


def run_check(name: str, fn, *args) -> list[Result]:
    try:
        return fn(*args)
    except RuntimeError as exc:
        return [Result(name, False, str(exc))]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base-url", required=True, help="live site URL, e.g. https://yourname.duckdns.org")
    parser.add_argument("--skip-upload", action="store_true", help="skip the 11 MB upload check (slow mobile links)")
    parser.add_argument(
        "--allow-http", action="store_true", help="local testing only: allow http:// (skips the header check)"
    )
    parser.add_argument("--timeout", type=float, default=90.0, help="seconds per request (default %(default)s)")
    args = parser.parse_args(argv)

    base = args.base_url.rstrip("/")
    https = base.lower().startswith("https://")
    if not https and not args.allow_http:
        print("qa_mobile_check: use the https:// URL for the mobile test (--allow-http is for local runs only)", file=sys.stderr)
        return 2

    results: list[Result] = []
    results += run_check("/health over HTTPS", check_health, base, args.timeout)
    results += run_check("pages", check_pages, base, args.timeout)
    results += run_check("Urdu font served", check_font, base, args.timeout)
    if args.skip_upload:
        results.append(Result("11 MB upload -> 413", True, "SKIPPED (--skip-upload)"))
    else:
        results += run_check("11 MB upload -> 413", check_413, base, args.timeout)
    if https:
        results += run_check("security headers on /", check_headers, base, args.timeout)
    else:
        results.append(Result("security headers on /", True, "SKIPPED (http:// local run)"))

    for r in results:
        print(f"{'PASS' if r.ok else 'FAIL'}  {r.name:<28} {r.detail}")
    failed = [r for r in results if not r.ok]
    passed = len(results) - len(failed)
    print(f"qa_mobile_check: {passed}/{len(results)} passed ({base})")
    if failed:
        print("Open a qa-bug issue for each FAIL. Steps: docs/mobile_qa.md", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
