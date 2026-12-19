"""Canonical finding IDs (specs.md 6.2). Part of the frozen integration contract.

Every analyzer, the scorer, the explainer templates and the frontend use these IDs.
Adding or renaming an ID changes the contract: tell the team first.

The sandbox image does not import this module; sandbox analyzers must emit the
same IDs and default severities listed here (and in specs.md 6.2).
"""

from __future__ import annotations

from typing import NamedTuple


class FindingSpec(NamedTuple):
    category: str
    severity: str  # default severity; analyzers may raise or lower it per case
    title: str  # short English title; the explainer writes the user-facing text


# Prefix IDs: the full ID is "<prefix><name>", e.g. "YARA_MATCH:eicar_test".
# Severity for these comes from the rule's meta, so the default is only a fallback.
PREFIX_IDS: dict[str, FindingSpec] = {
    "YARA_MATCH:": FindingSpec("yara", "medium", "Matched a known threat pattern"),
}

FINDINGS: dict[str, FindingSpec] = {
    # file_type
    "TYPE_MISMATCH": FindingSpec("file_type", "high", "Extension does not match real file type"),
    "DOUBLE_EXTENSION": FindingSpec("file_type", "high", "File name has a double extension"),
    "EXECUTABLE_CONTENT": FindingSpec("file_type", "critical", "File contains a program"),
    # office
    "VBA_MACRO_PRESENT": FindingSpec("office", "medium", "Document contains macros"),
    "VBA_AUTOEXEC": FindingSpec("office", "high", "Macro runs automatically when opened"),
    "VBA_SUSPICIOUS_KEYWORD": FindingSpec("office", "high", "Macro uses risky commands"),
    "OFFICE_EXTERNAL_LINK": FindingSpec("office", "medium", "Document loads content from the internet"),
    # pdf
    "PDF_JAVASCRIPT": FindingSpec("pdf", "high", "PDF contains JavaScript"),
    "PDF_OPENACTION": FindingSpec("pdf", "medium", "PDF runs an action when opened"),
    "PDF_LAUNCH": FindingSpec("pdf", "critical", "PDF tries to launch a program"),
    "PDF_EMBEDDED_FILE": FindingSpec("pdf", "medium", "PDF has a file hidden inside it"),
    # hidden_text
    "HIDDEN_TEXT_COLOR": FindingSpec("hidden_text", "medium", "Text hidden with white or invisible color"),
    "HIDDEN_TEXT_TINY": FindingSpec("hidden_text", "medium", "Text too small to read"),
    "ZERO_WIDTH_CHARS": FindingSpec("hidden_text", "medium", "Invisible characters in the text"),
    "HIDDEN_COMMENT": FindingSpec("hidden_text", "low", "Hidden comment in the document"),
    "SUSPICIOUS_METADATA": FindingSpec("hidden_text", "low", "Unusual text in document properties"),
    # injection
    "PROMPT_INJECTION": FindingSpec("injection", "high", "Instructions aimed at AI tools"),
    "PROMPT_INJECTION_HIDDEN": FindingSpec("injection", "critical", "Hidden instructions aimed at AI tools"),
    # link (app/link_analyzer.py) — added for #2
    "LOOKALIKE_DOMAIN": FindingSpec("link", "high", "Website name imitates a known brand"),
    "BRAND_IN_URL": FindingSpec("link", "high", "Brand name used on a website it does not own"),
    "PUNYCODE_DOMAIN": FindingSpec("link", "high", "Website name uses look-alike letters"),
    "NEW_DOMAIN": FindingSpec("link", "medium", "Website was registered very recently"),
    "WHOIS_UNAVAILABLE": FindingSpec("link", "info", "Could not check the website's age"),
    "SHORTENED_URL": FindingSpec("link", "low", "Link is shortened and hides its destination"),
    "REDIRECT_BLOCKED": FindingSpec("link", "medium", "Link redirects to a private or internal address"),
    "NO_HTTPS": FindingSpec("link", "low", "Link is not encrypted (no HTTPS)"),
    "IP_URL": FindingSpec("link", "medium", "Link uses a raw IP address instead of a name"),
    # message (app/message_analyzer.py) — added for #2
    "SCAM_CREDENTIAL_REQUEST": FindingSpec("message", "high", "Asks for an OTP, PIN, CNIC or password"),
    "SCAM_PRIZE": FindingSpec("message", "medium", "Promises a prize or money"),
    "SCAM_AUTHORITY": FindingSpec("message", "medium", "Claims to be from a bank or government body"),
    "SCAM_URGENCY": FindingSpec("message", "medium", "Pressures you to act quickly"),
    "SCAM_LLM_FLAG": FindingSpec("message", "medium", "AI review found scam tactics"),
    # system
    "PARSE_ERROR": FindingSpec("system", "low", "Part of the file could not be checked"),
}


def lookup(finding_id: str) -> FindingSpec | None:
    """Return the spec for an ID, including prefix IDs such as YARA_MATCH:<rule>."""
    if finding_id in FINDINGS:
        return FINDINGS[finding_id]
    for prefix, spec in PREFIX_IDS.items():
        if finding_id.startswith(prefix) and len(finding_id) > len(prefix):
            return spec
    return None


def is_known(finding_id: str) -> bool:
    return lookup(finding_id) is not None
