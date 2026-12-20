# Demo files (specs.md 17, issues #57, #13)

Harmless, deterministic demo inputs for the 3-minute demo (`docs/demo_script.md`).
`Invoice.pdf` and `hidden_white.docx` are copied from `scripts/build_testdata.py` output;
the builder regenerates them byte-for-byte. Nothing here runs code.

| File | Demo step | How to use | Expected now (checked live 20 Dec 2026) |
|---|---|---|---|
| `Invoice.pdf` | 0:00–0:30 hook (optional on-screen proof) | File tab, upload `Invoice.pdf` | `HIGH_RISK` 90: `EXECUTABLE_CONTENT`, `TYPE_MISMATCH` (no cleaned copy) |
| `hidden_white.docx` | 1:00–2:00 | File tab, upload in Urdu | `HIGH_RISK` 80: `PROMPT_INJECTION_HIDDEN`, `HIDDEN_TEXT_COLOR`; cleaned copy available and re-scans `NO_THREATS_FOUND` |
| `scam_link.txt` | optional bonus / fallback | Link tab, paste its single line | `SUSPICIOUS`: `LOOKALIKE_DOMAIN` |
| `scam_message.txt` | 2:30–3:00 | Message tab, or send the same text on WhatsApp | `HIGH_RISK`: `SCAM_CREDENTIAL_REQUEST`, `SCAM_AUTHORITY`, `SCAM_PRIZE`, `SCAM_URGENCY` (+ `SCAM_LLM_FLAG` when the LLM adds it) |

## Pre-warm before recording (#13)

```bash
python scripts/prewarm.py --base-url https://<DOMAIN>
```

It scans every input above in English and Urdu (8 scans: 2 files, 1 link, 1 message)
and reports `8/8 scans have a cached LLM explanation` when the cache is warm.
Individual filters still work, e.g. `prewarm.py Invoice.pdf --url https://... --message msg.txt`.

The live scoreboard round needs `AUTO_ACCEPT_RULES=true` on the VM's `.env` so the
learned rule goes live; see `docs/demo_script.md` pre-flight.
