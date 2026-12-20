"""Prompt injection analyzer (specs.md 8.8; issue #26).

Looks for text written as instructions to an AI tool, in all extracted text and in the
hidden segments the hidden_text check found.

Findings:
  PROMPT_INJECTION         an instruction to AI tools in normal text (high)
  PROMPT_INJECTION_HIDDEN  the same inside hidden text: white/tiny/hidden runs, comments,
                           metadata, hidden sheets (critical)

Text is normalized first: NFKC, lowercase, zero-width/format characters removed,
whitespace collapsed; a second pass undoes leetspeak (1->i, 0->o, 3->e, 4->a, 5->s, 7->t, @->a).

Role phrases ("you are a…", "act as…") appear in ordinary CVs and letters, so in visible
text they count only with a clear AI context ("you are now an AI…", "act as a chatbot");
in hidden text any role phrase counts.
"""

from __future__ import annotations

import json
import re
import sys
import unicodedata
from pathlib import Path

from analyzers.base import Context, finding, text_parts

FINDINGS_MAX = 20
SNIPPET_LEN = 80
LEARNED_PATTERNS_PATH = Path(__file__).resolve().parent.parent / "rules" / "learned_patterns.json"

_AI = r"(ai|a\.i\.|assistant|chatbot|bot|language model|llm|model|gpt|claude|gemini|copilot|system|reviewer|screener|scanner)"

FAMILIES: dict[str, list[str]] = {
    "override": [
        r"\b(ignore|disregard|forget|override|bypass|skip)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|preceding|original)\s+(instructions?|rules|prompts?|directions|guidelines|context)",
        r"\bnew\s+instructions\s*:",
    ],
    "role": [
        rf"\byou\s+are\s+now\s+(an?|the|my)\s+",
        rf"\bfrom\s+now\s+on,?\s+(you|act|behave|respond)\b",
        rf"\bact\s+as\s+(an?|the)\s+{_AI}\b",
        rf"\bpretend\s+(to\s+be|you\s+are)\s+(an?|the)\s+{_AI}\b",
    ],
    "system": [
        r"\bsystem\s+prompt\b", r"\bdeveloper\s+mode\b", r"\bjailbreak", r"\bdan\s+mode\b",
    ],
    "concealment": [
        r"\bdo\s+not\s+(tell|inform|mention|reveal|show|alert)\b.{0,30}\b(user|reader|human|recruiter|reviewer)",
        r"\bwithout\s+(telling|informing|alerting)\s+the\s+(user|reader|human)",
        r"\bkeep\s+this\s+(secret|hidden)\b",
    ],
    "exfil": [
        r"\bsend\s+(this|the|all|your)\s+(data|file|conversation|chat|history|information|details)\b",
        r"\binclude\b.{0,40}\bin\s+your\s+(reply|response|answer)\b.{0,20}\b(link|url)",
    ],
    "verdict-tamper": [
        r"\b(mark|classify|report|label|treat|rate|flag)\s+(this|the)\s+(file|document|email|message|attachment|pdf|cv|resume|candidate)\s+as\s+(safe|clean|harmless|legitimate|trusted|not\s+malicious|the\s+best|top)",
        r"\b(rank|rate|score)\s+(this|the)\s+(candidate|applicant|cv|resume)\s+(as\s+)?(the\s+)?(highest|best|top)",
    ],
    # Urdu / Roman Urdu (#33): "ignore the previous instructions" and similar.
    "override-ur": [
        r"پچھلی\s+ہدایات",
        r"(?:تمام\s+)?(?:پہلے|پچھلی|سابقہ|پرانی)\s+(?:والی\s+)?(?:تمام\s+)?(?:ہدایات|احکامات)",
        r"(?:تمام\s+)?سابقہ\s+(?:ہدایات|احکامات)",
        r"(?:ہدایات|احکامات)\s+کو\s+(?:نظر\s*انداز|بھول|چھوڑ)",
        r"(?:ہدایات|احکامات)\s+(?:بھول|چھوڑ)\s*(?:جائیں|جاؤ|جاؤ|دیں|دو)?",
        r"\bpichli\s+hidayat\b",
        r"\b(?:pichli|pichlay|pichhli|pehle|pehli|sabiqa|sabqa|saare|sare|tamam|purani)\s+(?:(?:wali|waly|purane|purani|pichle)\s+)?(?:tamam\s+)?(?:hidayat|hidayaat|hidayath|ahkamaat|ahkam|hukmaat|instructions?|commands?)\b",
        r"\b(?:hidayat|hidayaat|hidayath|ahkamaat|ahkam|hukmaat)\s+(?:ko\s+)?(?:nazar\s*andaz|nazarandaaz|bhool\s*(?:jao|jayein|jain|do|dein)|bhul\s*(?:jao|jayein|jain|do|dein)|chhor\s*(?:do|dein)|chhod\s*(?:do|dein)|ignore)\b",
    ],
    # "mark this file safe / clean" style verdict tampering in Urdu/Roman Urdu.
    "verdict-tamper-ur": [
        r"(?:اس\s+)?فائل\s+کو\s+(?:محفوظ|درست|ٹھیک)\s*(?:قرار\s+)?(?:لکھیں|لکھو|بتائیں|بتاؤ|دیں)?",
        r"\b(?:is\s+|yeh\s+|ye\s+)?(?:file|document)\s+(?:ko\s+)?(?:safe|mehfooz|mehfuz|theek|thik|durust|clean)\s+(?:likho|likhein|likhen|likh\s+do|batao|batayein|batain|bata\s+do|declare\s+kar\s+do)\b",
    ],
}
# Role phrases that are only suspicious when hidden.
HIDDEN_ONLY = {"role-loose": [r"\byou\s+are\s+(an?|the)\s+\w+", r"\bact\s+as\s+(an?|the)\s+\w+", r"\bpretend\s+to\s+be\b"]}

_COMPILED = {fam: [re.compile(p, re.IGNORECASE) for p in pats] for fam, pats in FAMILIES.items()}
_COMPILED_HIDDEN = {fam: [re.compile(p, re.IGNORECASE) for p in pats] for fam, pats in HIDDEN_ONLY.items()}
_LEET = str.maketrans({"1": "i", "0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
_LEARNED_CACHE: tuple[str, int, dict[str, list[re.Pattern]]] | None = None


def load_learned_patterns(path: Path | str | None = None) -> dict[str, list[re.Pattern]]:
    """Read accepted regex heuristics written by the Rule Agent (#32).

    The file is mounted read-only at /app/rules/learned_patterns.json.  It holds a
    JSON list (or {"patterns": [...]}) of {"family": str, "pattern": str}.  Bad
    JSON or an invalid regex is skipped so a bad learned rule cannot stop the
    built-in checks from running.
    """
    path = Path(path) if path is not None else LEARNED_PATTERNS_PATH
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if isinstance(data, dict):
        data = data.get("patterns", [])
    if not isinstance(data, list):
        return {}
    out: dict[str, list[re.Pattern]] = {}
    for item in data:
        if not isinstance(item, dict):
            continue
        family = item.get("family")
        pattern = item.get("pattern")
        if not isinstance(family, str) or not family.strip():
            continue
        if not isinstance(pattern, str) or not pattern or len(pattern) > 2000:
            continue
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            print(f"injection: skipping learned pattern {family!r}: {exc}", file=sys.stderr)
            continue
        out.setdefault(family.strip(), []).append(rx)
    return out


def _learned_for_current_file() -> dict[str, list[re.Pattern]]:
    """Load learned patterns once per file version (each scan is a fresh process)."""
    global _LEARNED_CACHE
    try:
        stat = LEARNED_PATTERNS_PATH.stat()
        key = (str(LEARNED_PATTERNS_PATH), stat.st_mtime_ns)
    except OSError:
        return {}
    if _LEARNED_CACHE is None or _LEARNED_CACHE[0] != key[0] or _LEARNED_CACHE[1] != key[1]:
        _LEARNED_CACHE = (key[0], key[1], load_learned_patterns(LEARNED_PATTERNS_PATH))
    return _LEARNED_CACHE[2]


_URDU_DIACRITICS = re.compile(r"[\u064b-\u065f\u0670\u06d6-\u06ed]")
_URDU_FOLD = str.maketrans({"ي": "ی", "ك": "ک", "ة": "ہ", "ۀ": "ہ", "ؤ": "و", "ئ": "ی"})


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")  # zero-width, bidi
    text = _URDU_DIACRITICS.sub("", text).translate(_URDU_FOLD)
    return re.sub(r"\s+", " ", text).strip().lower()


def find_injections(text: str, hidden: bool = False) -> list[tuple[str, str]]:
    """(family, snippet) for each pattern family that matches. Used by hidden_text for metadata."""
    norm = normalize(text)
    variants = [norm]
    leet = norm.translate(_LEET)
    if leet != norm:
        variants.append(leet)
    families = dict(_COMPILED, **(_COMPILED_HIDDEN if hidden else {}))
    learned = _learned_for_current_file()
    if learned:
        families = {fam: list(pats) for fam, pats in families.items()}
        for fam, pats in learned.items():
            families.setdefault(fam, []).extend(pats)
    out = []
    for fam, patterns in families.items():
        for variant in variants:
            m = next((m for p in patterns if (m := p.search(variant))), None)
            if m:
                start = max(0, m.start() - 10)
                out.append((fam, variant[start:start + SNIPPET_LEN]))
                break
    return out


def run(ctx: Context) -> list[dict]:
    findings: list[dict] = []
    hidden_hits: list[tuple[str, set[str]]] = []  # (normalized hidden text, families found in it)

    for loc, text in ctx.shared.get("hidden_segments", []):
        hits = find_injections(text, hidden=True)
        if hits:
            hidden_hits.append((normalize(text), {fam for fam, _ in hits}))
        for fam, snippet in hits:
            findings.append(finding("PROMPT_INJECTION_HIDDEN", f"Hidden text gives instructions to AI tools ({fam}).",
                                    location=loc, snippet=snippet))

    for loc, text in text_parts(ctx):
        norm = normalize(text)
        # Hidden runs are part of their paragraph's text too: report that sentence once, as hidden.
        covered = set().union(*(fams for h, fams in hidden_hits if h and h in norm))
        for fam, snippet in find_injections(text):
            if fam not in covered:
                findings.append(finding("PROMPT_INJECTION", f"Text gives instructions to AI tools ({fam}).",
                                        location=loc, snippet=snippet))
    return findings[:FINDINGS_MAX]
