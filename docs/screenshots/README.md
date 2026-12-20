# Screenshots (issue #56)

Live site: `https://safegate-ai.duckdns.org` (captured 20 Dec 2026).
Keep these names; the deck (`docs/SafeGate_AI_Slides.pptx`) and README link to them.

| File | Shows | Source / notes |
|---|---|---|
| `home.png` | Upload page with File / Link / Message tabs and privacy note | Live `/` (used on slide 8) |
| `result_en.png` | English result for `hidden_white.docx`: HIGH RISK 80, evidence and cleaned-copy card | Live scan, 20 Dec 2026 |
| `result_ur.png` | Urdu RTL result for `hidden_white.docx`: HIGH RISK 80 with Urdu explanation, evidence and cleaned copy | Live scan, 20 Dec 2026 (used on slide 8) |
| `cleaned_download.png` | Cleaned-copy card: **Download cleaned copy**, *Removed: hidden text*, **Re-check: NO THREATS FOUND** | Cropped from `result_en.png`; the live download returned `200` (36,740 bytes), and the downloaded `.docx` had 0 white runs and no injection text |
| `scoreboard.png` | Red Team scoreboard: 92.3% → 100% chart, misses by technique, learned rule with `0 ✓` | Captured from the app with the two-round demo fixture from #37/#51 (same values as the tested scenario) |
| `whatsapp_reply.png` | WhatsApp-style reply for `testdata/demo/scam_message.txt`: HIGH RISK 90 in Urdu | **Rendered preview** from the live `/api/scan/text` result and `app.whatsapp.format_result`; replace with a phone screenshot when someone has one |

## Still to do outside the repo (Drive)

1. Create the shared Google Drive folder and upload: `docs/SafeGate_AI_Slides.pptx`, the PRD export, the video (#52), `docs/description.md` and these screenshots.
2. Set sharing to **Anyone with the link can view**, then open the folder link in an incognito window.
3. Replace `whatsapp_reply.png` with a real phone capture if available; the current image is labelled on-image as a rendered preview from the live reply text.
4. Have the README (#49) reference `docs/screenshots/` (upload page, EN + UR results, scoreboard, WhatsApp).
