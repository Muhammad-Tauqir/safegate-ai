# Demo files (specs.md 17, issues #57, #13)

Copied from `scripts/build_testdata.py` output. Harmless: nothing here runs code.

| File | Demo step | Expected now |
|---|---|---|
| `Invoice.pdf` | 0:20, "real type is different" | HIGH_RISK 90 (EXECUTABLE_CONTENT + TYPE_MISMATCH) |
| `hidden_white.docx` | 1:00, hidden AI instruction + cleaned copy | HIGH_RISK once the hidden text (#21) and injection (#26) analyzers and Office disarm (#22) land; NO_THREATS_FOUND until then |

The scam link for step 2:30 is a URL scan, not a file. Pre-warm it with
`python scripts/prewarm.py --url "https://jazzcassh.com.pk/verify"` once `POST /api/scan/url` (#58) exists.
The scam message (`testdata/risky/generated/scam_message.txt`) goes through `/api/scan/text` (#45).

`scripts/prewarm.py` scans every file here (except this README) in English and Urdu.
Rebuild after changing the builders: `python scripts/build_testdata.py`, then copy the files again.
