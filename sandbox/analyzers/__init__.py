"""Sandbox analyzers (specs.md 8.3-8.9).

Each analyzer is a module in this package with one function:

    def run(ctx: Context) -> list[dict]

It returns findings built with analyzers.base.finding(). It may raise: analyze.py
turns any exception into a PARSE_ERROR finding and carries on with the next check.

REGISTRY is the run order: (check name used in checks_run, module name). The filetype
check runs first because it fills ctx.file["detected_mime"] for the others. A module
that does not exist yet is skipped, so checks can land one issue at a time.
"""

REGISTRY: list[tuple[str, str]] = [
    ("filetype", "filetype_check"),  # #17
    # office and pdf extract text before yara, so YARA can match it (compressed files hide strings)
    ("office", "office"),  # #19
    ("pdf", "pdf"),  # #20
    ("yara", "yara_engine"),  # #18
    ("hidden_text", "hidden_text"),  # #21
    ("injection", "injection"),  # #26
]
