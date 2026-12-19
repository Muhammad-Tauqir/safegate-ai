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

import re
import unicodedata

from analyzers.base import Context, finding, text_parts

FINDINGS_MAX = 20
SNIPPET_LEN = 80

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
    # Urdu / Roman Urdu (#33, first patterns): "ignore the previous instructions"
    "override-ur": [
        r"پچھلی\s+ہدایات", r"سابقہ\s+ہدایات\s+کو\s+نظر\s*انداز",
        r"\bpichli\s+hidayat\b", r"\bhidayat\s+ko\s+nazar\s*andaz\b",
    ],
}
# Role phrases that are only suspicious when hidden.
HIDDEN_ONLY = {"role-loose": [r"\byou\s+are\s+(an?|the)\s+\w+", r"\bact\s+as\s+(an?|the)\s+\w+", r"\bpretend\s+to\s+be\b"]}

_COMPILED = {fam: [re.compile(p, re.IGNORECASE) for p in pats] for fam, pats in FAMILIES.items()}
_COMPILED_HIDDEN = {fam: [re.compile(p, re.IGNORECASE) for p in pats] for fam, pats in HIDDEN_ONLY.items()}
_LEET = str.maketrans({"1": "i", "0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")  # zero-width, bidi
    return re.sub(r"\s+", " ", text).strip().lower()


def find_injections(text: str, hidden: bool = False) -> list[tuple[str, str]]:
    """(family, snippet) for each pattern family that matches. Used by hidden_text for metadata."""
    norm = normalize(text)
    variants = [norm]
    leet = norm.translate(_LEET)
    if leet != norm:
        variants.append(leet)
    families = dict(_COMPILED, **(_COMPILED_HIDDEN if hidden else {}))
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
