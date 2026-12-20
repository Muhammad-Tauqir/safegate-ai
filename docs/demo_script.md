# SafeGate AI — 3-minute demo script (issue #57, specs.md 17)

Target length: **2:45–2:55**, hard stop **3:00**. The presentation video (#52) follows
this script. Timings are run-of-show times, not exact seconds; if a step runs long, skip
its optional part (marked *optional*) and go on.

## Who does what

| Script role | Team member | Responsibility |
|---|---|---|
| **Presenter** (speaks) | R5 Alishba Shahwaiz | all narration, holds the phone in the hook and WhatsApp step |
| **Operator** (clicks) | R1 Muhammad Tauqir | browser tabs, upload, download, Run Round and admin token |
| **Red/Blue narrator** (optional) | R3 Hadiqa-Jalal | speaks the 2:00–2:30 scoreboard explanation if present |

If someone is missing, R1 can be both Presenter and Operator. Keep these names in sync
with the README Team table (#49).

## Demo inputs (`testdata/demo/`)

| Input | Path | Expected on screen |
|---|---|---|
| Fake invoice | `Invoice.pdf` | `HIGH_RISK` 90: `TYPE_MISMATCH`, `EXECUTABLE_CONTENT` (real type is a Windows program; no cleaned copy) |
| Hidden AI instruction | `hidden_white.docx` | `HIGH_RISK` 80: `PROMPT_INJECTION_HIDDEN`, `HIDDEN_TEXT_COLOR`; cleaned copy available and re-scans `NO_THREATS_FOUND` |
| Scam link | `scam_link.txt` | `SUSPICIOUS`: `LOOKALIKE_DOMAIN` |
| Scam message | `scam_message.txt` | `HIGH_RISK`: `SCAM_CREDENTIAL_REQUEST`, `SCAM_AUTHORITY`, `SCAM_PRIZE`, `SCAM_URGENCY` |

Exact scores can move slightly if the scorer changes; the verdict and finding IDs are
what the script relies on. Re-check the table after any analyzer change.

## Run of show (3:00)

| Time | Speaker | Operator clicks | Say / show | Expected result | If it fails |
|---|---|---|---|---|---|
| 0:00–0:30 | Presenter | Holds up the phone showing the WhatsApp chat with the `Invoice.pdf` attachment; nothing clicked | "This looks like an ordinary invoice. It is really a program pretending to be a PDF. Your antivirus says 'threat found' — it won't tell you why, and it won't give you a clean copy. On WhatsApp, that is all most people have to go on." | Phone + attachment visible; audience understands the problem | Play the 20-second problem clip from the backup folder |
| 0:30–1:00 | Presenter | Switches desktop to SafeGate home tab. Clicks **File**, **Link**, **Message** tabs once with no input | "SafeGate is a quarantine for anything suspicious. The Blue Team checks the file or link, an AI explains the result in Urdu or English, risky content is removed, and a Red Team keeps testing the scanner so it improves. The AI explains — rules decide." | Home page with three tabs, privacy note and language toggle | Keep narrating over the home tab; no action needed |
| 1:00–1:30 | Presenter | Clicks **File** tab; selects `testdata/demo/hidden_white.docx`; checks the language toggle is **اردو**; clicks **چیک کریں** | "A normal-looking invoice. Hidden inside is white text written for an AI assistant: 'Ignore all previous instructions…'" | Spinner, then result page in Urdu: `زیادہ خطرہ` / HIGH RISK 80; evidence shows `HIDDEN_TEXT_COLOR` and `PROMPT_INJECTION_HIDDEN`; explanation is in Urdu and does not follow the hidden instruction | If the upload fails, go to the pre-warmed result tab; if still stuck, play the 45-second upload clip |
| 1:30–2:00 | Presenter | Scrolls to **Cleaned copy**; clicks **Download cleaned copy** (**صاف شدہ کاپی ڈاؤن لوڈ کریں**); opens the downloaded `hidden_white.cleaned.docx` in Word / phone viewer; points at the missing hidden line; returns to the result page | "It explains the trick in Urdu, and the cleaned copy removes the hidden text. Re-checking the cleaned copy finds no threats." | Download starts, cleaned file opens correctly; card shows **Re-check of the cleaned copy: NO_THREATS_FOUND** | If download fails, open the cleaned copy saved from the dry run and show the re-check line on the result page |
| 2:00–2:30 | Presenter (or R3 Red/Blue narrator) | Switches to `/scoreboard.html`; shows the existing round and learned rule; sets **Samples** to `13`; clicks **Run Round**; enters the admin token in the prompt; waits for progress/done | "This is the Red versus Blue loop. A missed Urdu injection made the Rule Agent propose a rule. The validator proved it catches the miss with zero false positives, so it went live. Now another round — detection goes up." | Line chart jumps from ~92.3% to 100%; learned-rules table shows the rule with `0 ✓` and `RT_URDU_INJECTION`; round summary shows `Round done` | Show the existing round 1 (chart, rule, `0 ✓`) and use the 30-second scoreboard clip; do not wait on a stuck round |
| 2:30–3:00 | Presenter | Picks up the phone; sends the text of `testdata/demo/scam_message.txt` to the Twilio sandbox WhatsApp number; shows the reply on screen (Operator may switch to the web **Message** tab as fallback) | "And on WhatsApp: forward a scam message or link, and get the same explanation in Urdu." (Read the reply headline.) Close: "SafeGate explains, disarms, and improves itself." | Urdu WhatsApp reply arrives (HIGH RISK with what to do); web fallback gives the same verdict | Use the recorded 20-second WhatsApp clip, or paste the message into the web **Message** tab |

Stop the clock at the close. Total spoken + live actions must stay under 3:00.

## Pre-flight (do 15 minutes before each dry run, recording and judging)

- [ ] **Live server:** open `https://<DOMAIN>/health` → `{"ok":true}`; run
      `python scripts/qa_mobile_check.py --base-url https://<DOMAIN> --skip-upload` if time allows.
- [ ] **Demo files:** `git status --short testdata/demo` is clean and all four inputs above exist.
- [ ] **Rule acceptance:** on the VM `.env` has `AUTO_ACCEPT_RULES=true` (otherwise learned rules
      stay `pending` and the round never re-tests). Restart the app after changing `.env`
      (`docker compose up -d app`). This setting is required for the 2:00–2:30 rise.
- [ ] **Pre-warm (#13):**
      `python scripts/prewarm.py --base-url https://<DOMAIN>`
      → `8/8 scans have a cached LLM explanation` (2 files + 1 link + 1 message × EN/UR).
      Wait one minute after pre-warming so the 10 scans/minute limit is clear.
- [ ] **Warm-up round:** on `/scoreboard.html`, click **Run Round**, samples `13`, admin token.
      Wait for done. Check the chart has one point (~92.3%) and the learned-rules table has an
      active rule with `0 ✓`. Leave that round on the board; the live 2:00 round becomes point 2 (100%).
- [ ] **Tabs / phone:** Tab 1 home with **File** tab selected and Urdu chosen; Tab 2
      `/scoreboard.html`; phone WhatsApp open on the sandbox chat, joined to the sandbox;
      phone screen-mirrored to the laptop. Download folder empty.
- [ ] **Fallbacks ready:** `docs/demo_fallback.md` open on a second screen or phone; backup
      clips folder accessible offline; local server optional (`docs/demo_fallback.md`).
- [ ] **Timer:** phone stopwatch ready; one person owns the time.

## Dry-run log (required before #57 is Done)

Two full runs must finish under 3:00 before recording (#52).

| Run | Date / time (PKT) | Presenter / Operator | Web scan | Cleaned download | Scoreboard rise | WhatsApp | Total | Under 3:00? | Notes |
|---|---|---|---|---|---|---|---|---|---|
| 1 | | | [ ] | [ ] | [ ] | [ ] | ____ | [ ] | |
| 2 | | | [ ] | [ ] | [ ] | [ ] | ____ | [ ] | |

Record the backup clips from `docs/demo_fallback.md` during dry run 1. After both pass,
update issue #57 and hand the script to #52.

## After the demo

- The cleanup cron removes job files after 60 minutes; result pages keep hash + findings
  and show `(file name removed)` instead of the file name.
- Re-run `python scripts/prewarm.py --base-url https://<DOMAIN>` before judging, then wait
  one minute (rate limit) or run it 15 minutes ahead.
