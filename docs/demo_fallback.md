# Demo fallback plan (issue #57, specs.md 18)

Never debug live. If a step is not working within **5 seconds**, switch to its fallback
and keep the narration going. Keep this file open on a second screen or phone and keep
the backup clips offline on the presenting laptop.

## Emergency summary

| Failure | Immediate fallback | Narrate |
|---|---|---|
| Live server / Oracle / internet down | Switch to the local server (commands below). If that is not ready, play the full 3-minute backup recording in the Drive folder. | "Here is the same flow on the backup instance / recording." |
| LLM slow, 429 or down | Pre-warmed results use the cache; otherwise the template explanation still appears ("Standard explanation"). Keep moving. | "The verdict and findings are rule-based; the explanation also has an offline template." |
| File upload or result page fails | Open the pre-warmed `hidden_white.docx` result tab, or play the 45-second upload clip. | "Here is the result from the pre-warmed demo." |
| Cleaned download fails | Open `hidden_white.cleaned.docx` saved during the dry run; show the `NO_THREATS_FOUND` re-check line. | "The cleaned copy was produced before; its re-check found no threats." |
| Scoreboard round does not start / no admin token | Show the already completed round (chart, learned rule, `0 ✓`). Play the 30-second scoreboard clip if needed. | "Round 1 already shows the rule learned from the missed Urdu injection with zero false positives." |
| Rule stays `pending` (`AUTO_ACCEPT_RULES=false`) | Do not wait. Show the pending rule with FP=0 on the scoreboard and explain that an admin approves it; use the pre-run scoreboard clip for the rise. | "The validator accepted it; admin approval is the gate in this environment." |
| WhatsApp / Twilio fails | Paste `testdata/demo/scam_message.txt` into the web **Message** tab; if that fails too, play the 20-second WhatsApp clip. | "The same analyzer answers on WhatsApp; here is the reply." |
| Time is over 2:45 | Skip the optional scam-link demo and shorten the 0:30 solution line; keep hidden_white + cleaned copy + scoreboard. | Close with the final line and stop. |

## Local fallback server (laptop, no Oracle need)

Run this before the session if the venue internet or the VM is a risk. It needs Docker
and the repo checked out on the presenting laptop. Use a phone hotspot if venue Wi-Fi
is unreliable.

```bash
cp .env.example .env          # set GROQ_API_KEY / GEMINI_API_KEY, ADMIN_TOKEN; APP_ENV=dev
docker build -t safegate-sandbox:latest ./sandbox
docker compose up -d --build
curl http://localhost:8000/health
```

Open `http://localhost:8000/` instead of the HTTPS URL. Warm its cache and scoreboard:

```bash
python scripts/prewarm.py --base-url http://localhost:8000
```

For the scoreboard rise on the local server, set `AUTO_ACCEPT_RULES=true` in `.env`
before `docker compose up -d app`, then run one warm-up round (`n=13`) before the demo.
WhatsApp is not available locally; use the web **Message** tab there.

## Backup clips to record during dry run 1

Store them in the shared Drive folder (#56) **and** in an offline folder on the
presenting laptop (for example `safegate-demo-backup/`). Play them once offline before
the session to prove they open.

| Clip | Length | What to capture | File name |
|---|---|---|---|
| Full emergency demo | 2:45 | One complete clean run of `docs/demo_script.md`, screen + narration | `demo_full_backup.mp4` |
| Upload / result | 45 s | Upload `hidden_white.docx`, Urdu result with evidence | `demo_upload_backup.mp4` |
| Cleaned copy | 20 s | Download and open `hidden_white.cleaned.docx`, re-check line | `demo_cleaned_backup.mp4` |
| Scoreboard rise | 30 s | Round 1 (~92.3%) → Run Round 13 → 100% and learned rule `0 ✓` | `demo_scoreboard_backup.mp4` |
| WhatsApp reply | 20 s | Send scam message to sandbox, Urdu reply appears | `demo_whatsapp_backup.mp4` |

During the dry run, also save a copy of the cleaned file as
`~/Desktop/safegate-demo-backup/hidden_white.cleaned.docx` (not committed to git), so the
download-failure fallback is local to the presenting laptop.

## What must never appear on screen

- `.env` contents, API keys, Twilio credentials, or the admin token (type it into the
  prompt without echoing; clear the prompt after use).
- A live debugger, terminal traceback, or a stuck spinner for more than 5 seconds.
