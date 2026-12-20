# Brand assets

- `docs/brand/hero.png` — banner illustration used in the README (cropped above the old generic icon labels/tagline)
- `docs/brand/logo.png` / `logo-192.png` — SG hexagon logo mark (also used as the app header mark and favicon)

# Screenshots (issue #56)

Live site: `https://safegate-ai.duckdns.org` (captured 20 Dec 2026).

## Real captures

| File | Shows | Source / notes |
|---|---|---|
| `home.png` | Upload page with File / Link / Message tabs and privacy note | Live `/` (used on slide 8) |
| `result_en.png` | English result for `hidden_white.docx`: HIGH RISK 80, evidence and cleaned-copy card | Live scan, 20 Dec 2026 (used on slide 8) |
| `result_ur.png` | Urdu RTL result for `hidden_white.docx`: HIGH RISK 80 with Urdu explanation, evidence and cleaned copy | Live scan, 20 Dec 2026 (used on slide 8) |
| `cleaned_download.png` | Cleaned-copy card: **Download cleaned copy**, *Removed: hidden text*, **Re-check: NO THREATS FOUND** | Cropped from `result_en.png`; live download returned `200` (36,740 bytes), and the downloaded `.docx` had 0 white runs and no injection text |
| `whatsapp_reply.png` | Real Twilio WhatsApp sandbox conversation: `Invoice.pdf` sent → SafeGate AI replies **HIGH RISK (90/100)** with reasons and what to do | Real phone screenshot supplied by the team, 20 Dec 2026; cropped to remove the Twilio sandbox join phrase and number |
| `scoreboard.png` | Live Red Team scoreboard: 2 rounds, detection 92.3% → 100%, miss `RT_URDU_INJECTION`, learned-rules section empty | Real live capture from `https://safegate-ai.duckdns.org/scoreboard.html`, 20 Dec 2026. On round 1 the live Rule Agent LLM returned no valid rule (`no_proposal`), then round 2 caught all 13 with the LLM planner, so no learned rule was stored. |

## Still to do outside the repo (Drive)

1. Create the shared Google Drive folder and upload: `docs/SafeGate_AI_Slides.pptx`, the PRD export, the video (#52), `docs/description.md` and the real screenshots.
2. Set sharing to **Anyone with the link can view**, then open the folder link in an incognito window.
3. Have the README (#49) reference `docs/screenshots/` (upload page, EN + UR results, scoreboard, WhatsApp).
