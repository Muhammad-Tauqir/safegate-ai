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

## Real capture still needed (do not use mockups)

| File to add | How to capture |
|---|---|
| `scoreboard.png` | On the live server (with `AUTO_ACCEPT_RULES=true` so the learned rule goes active), run a 13-sample warm-up round then a second round on `/scoreboard.html` so the chart shows detection rising; capture the page showing the chart, misses by technique and learned rule with FP=0 ✓. |

A seeded local scoreboard and a rendered chat preview were previously removed because they were not authentic screenshots. After adding the real `scoreboard.png`, update this table, `docs/submission_bundle.md`, slide 8 if desired, and `tests/test_screenshots.py`.

## Still to do outside the repo (Drive)

1. Create the shared Google Drive folder and upload: `docs/SafeGate_AI_Slides.pptx`, the PRD export, the video (#52), `docs/description.md` and the real screenshots.
2. Set sharing to **Anyone with the link can view**, then open the folder link in an incognito window.
3. Have the README (#49) reference `docs/screenshots/` (upload page, EN + UR results, scoreboard, WhatsApp).
