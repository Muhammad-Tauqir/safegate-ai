"""Scan every demo input once in English and Urdu, so judging hits a warm cache (specs.md 17; issue #13).

Each scan with an LLM explanation fills the cache (app/explain_cache.py for files,
URLs and messages), so the same input comes back at once during the demo. Run it
against the live server before recording and again before judging, then a second
time to check that the scans are now fast:

    python scripts/prewarm.py                                   # testdata/demo/, local server
    python scripts/prewarm.py --base-url https://yourname.duckdns.org
    python scripts/prewarm.py Invoice.pdf hidden_white.docx --url http://paypa1-login.example

A folder containing the demo inputs is split by kind (issue #57):
- Invoice.pdf, hidden_white.docx -> POST /api/scan/file
- scam_link.txt (first non-empty line) -> POST /api/scan/url
- scam_message.txt -> POST /api/scan/text
`--message FILE` adds another message file, and `--url` another link.

The server's 10 scans/min limit applies: on a 429 the script waits as long as the server
says and retries. Exit code 1 if any scan failed or came back with a template explanation
(that one was not cached: check the LLM keys and run again).
"""

from __future__ import annotations

import argparse
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DIR = ROOT / "testdata" / "demo"
LANGS = ("en", "ur")
MAX_RETRIES = 3
TIMEOUT_S = 120.0  # sandbox + disarm + LLM, with room to spare
DEMO_LINK_FILE = "scam_link.txt"
DEMO_MESSAGE_FILE = "scam_message.txt"


@dataclass
class Outcome:
    target: str
    lang: str
    status: str  # llm | template | error
    seconds: float
    detail: str = ""


def collect_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files += sorted(f for f in p.iterdir() if f.is_file() and not f.name.startswith(".") and f.name != "README.md")
        elif p.is_file():
            files.append(p)
        else:
            print(f"  not found: {p}", file=sys.stderr)
    return files


def post_with_retry(client: httpx.Client, send) -> httpx.Response:
    for _ in range(MAX_RETRIES):
        resp = send()
        if resp.status_code != 429:
            return resp
        wait = int(resp.headers.get("Retry-After", "60"))
        print(f"  rate limited, waiting {wait}s")
        time.sleep(wait)
    return resp


def outcome(target: str, lang: str, resp: httpx.Response, seconds: float) -> Outcome:
    if resp.status_code != 200:
        return Outcome(target, lang, "error", seconds, f"HTTP {resp.status_code}: {resp.text[:120]}")
    body = resp.json()
    source = (body.get("explanation") or {}).get("source", "?")
    return Outcome(target, lang, source, seconds, f"{body.get('verdict')} {body.get('score')}")


def scan_file(client: httpx.Client, path: Path, lang: str) -> Outcome:
    data = path.read_bytes()
    start = time.monotonic()
    resp = post_with_retry(
        client, lambda: client.post("/api/scan/file", files={"file": (path.name, data)}, data={"lang": lang})
    )
    return outcome(path.name, lang, resp, time.monotonic() - start)


def scan_url(client: httpx.Client, url: str, lang: str) -> Outcome:
    start = time.monotonic()
    resp = post_with_retry(client, lambda: client.post("/api/scan/url", json={"url": url, "lang": lang}))
    return outcome(url, lang, resp, time.monotonic() - start)


def scan_message(client: httpx.Client, text: str, lang: str, target: str = "message") -> Outcome:
    start = time.monotonic()
    resp = post_with_retry(client, lambda: client.post("/api/scan/text", json={"text": text, "lang": lang}))
    return outcome(target, lang, resp, time.monotonic() - start)


def split_demo_inputs(files: list[Path], urls: list[str],
                      messages: list[tuple[str, str]]) -> tuple[list[Path], list[str], list[tuple[str, str]]]:
    """Classify demo files: scam_link.txt -> URL, scam_message.txt -> message, rest -> file."""
    file_inputs, out_urls, out_messages = [], list(urls), list(messages)
    for p in files:
        if p.name == DEMO_LINK_FILE:
            url = next((line.strip() for line in p.read_text(encoding="utf-8").splitlines() if line.strip()), "")
            if url and url not in out_urls:
                out_urls.append(url)
        elif p.name == DEMO_MESSAGE_FILE:
            out_messages.append((p.name, p.read_text(encoding="utf-8")))
        else:
            file_inputs.append(p)
    return file_inputs, out_urls, out_messages


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="*", type=Path, default=[DEFAULT_DIR], help="files or folders (default testdata/demo/)")
    parser.add_argument("--url", action="append", default=[], help="a demo URL to scan as well (repeatable)")
    parser.add_argument("--message", action="append", type=Path, default=[], help="a message text file to scan as well")
    parser.add_argument("--base-url", default="http://localhost:8000", help="server to warm (default %(default)s)")
    args = parser.parse_args(argv)

    messages: list[tuple[str, str]] = []
    for p in args.message:
        if p.is_file():
            messages.append((p.name, p.read_text(encoding="utf-8")))
        else:
            print(f"  not found: {p}", file=sys.stderr)
    files, urls, messages = split_demo_inputs(collect_files(args.paths), args.url, messages)
    if not files and not urls and not messages:
        print("prewarm: nothing to scan", file=sys.stderr)
        return 1

    results: list[Outcome] = []
    with httpx.Client(base_url=args.base_url, timeout=TIMEOUT_S) as client:
        for lang in LANGS:
            jobs = [(f.name, lambda f=f: scan_file(client, f, lang)) for f in files]
            jobs += [(u, lambda u=u: scan_url(client, u, lang)) for u in urls]
            jobs += [(name, lambda name=name, text=text: scan_message(client, text, lang, name))
                     for name, text in messages]
            for name, job in jobs:
                try:
                    r = job()
                except httpx.HTTPError as exc:  # server down or timed out: report it, warm the rest
                    r = Outcome(name, lang, "error", 0.0, str(exc) or type(exc).__name__)
                results.append(r)
                print(f"  [{r.lang}] {r.target:<40} {r.status:<9} {r.seconds:6.1f}s  {r.detail}")

    warm = sum(r.status == "llm" for r in results)
    print(f"prewarm: {warm}/{len(results)} scans have a cached LLM explanation ({args.base_url})")
    return 0 if warm == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
