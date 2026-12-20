# Mobile QA over mobile data (issue #59, NFR Mobile)

Run this test before submission (`specs.md` 15). Done when:

- [ ] `/health` OK over HTTPS on mobile data
- [ ] Urdu explanation renders RTL correctly on mobile

Use at least 2 real phones (Android + iPhone if possible) over **mobile data, not Wi-Fi**.
Open a `qa-bug` issue for anything broken.

## What you need

- The live HTTPS URL: `https://<DOMAIN>` (from `.env` / DuckDNS).
- Two phones, Wi-Fi off, mobile data on (4G or 5G).
- Demo files in `testdata/demo/`: `Invoice.pdf`, `hidden_white.docx`.
- An 11 MB test file (not committed). Make it once on a computer and copy it to the phone:

  ```bash
  python -c "open('big11mb.pdf','wb').write(b'%PDF-1.4\n' + b'0' * (11 * 1024 * 1024))"
  ```

## Step 1: quick server checks (any computer)

Run the helper against the live URL. Paste its output into the #59 issue or the PR:

```bash
python scripts/qa_mobile_check.py --base-url https://<DOMAIN>
```

Pass = every line says `PASS`. It checks:

1. `/health` over HTTPS returns `200` and `{"ok": true}`.
2. `/` and `/result.html` load, and both carry the mobile viewport tag.
3. The bundled Urdu font (`/fonts/NotoNastaliqUrdu-arabic.woff2`) is served (HTTP 200, over 200 kB).
4. An 11 MB upload gets `413` with `{"error": "file_too_large"}` (the app's JSON message, not a blank page). Use `--skip-upload` to skip this on a slow link.
5. Caddy security headers are present on `/` (`Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).

Local laptop runs can use `--allow-http --base-url http://<laptop-ip>:8000`. That does **not**
count as the mobile-data test.

## Step 2: on each phone

Record the phone model, OS and browser. Do every row on both phones.

| # | Action | Expected |
|---|---|---|
| 1 | Open `https://<DOMAIN>/health` | Shows `{"ok": true}`; the browser shows HTTPS (padlock) |
| 2 | Open `https://<DOMAIN>/` | Page loads over mobile data; no horizontal scroll; tabs File / Link / Message fit |
| 3 | Tap the language button (`اردو`) | Page turns RTL; Urdu text uses Nastaliq font; reload keeps RTL with no left-to-right flash |
| 4 | File tab: choose `hidden_white.docx`, tap Scan | Spinner and status text show; result page opens |
| 5 | Result page | Verdict badge, score gauge, explanation and evidence table fit the screen; reload keeps the result; the "Where" column is hidden on narrow screens |
| 6 | Scan in Urdu (tap `اردو` before Scan) | Explanation is in Urdu, right-to-left, Nastaliq font; headings `وجوہات` / `کیا کریں` are RTL; code and URLs stay LTR |
| 7 | Result page: switch language | UI labels switch; the explanation stays in the language it was written in |
| 8 | Cleaned copy card: tap download (when offered) | File downloads, opens in the phone app, and the name ends with `.cleaned.<ext>` |
| 9 | Link tab: paste a known bad link, Scan | Result page opens with link info; Urdu works |
| 10 | Message tab: paste a scam SMS, Scan | Result page opens with message info (length, links found); Urdu works |
| 11 | File tab: choose `big11mb.pdf` (11 MB), Scan | Error shows in the chosen language: "This file is too big. The limit is 10 MB." or `یہ فائل بہت بڑی ہے۔ حد 10 ایم بی ہے۔`; nothing uploads |
| 12 | Check the footer and disclaimer | Disclaimer shows; no "safe" wording anywhere |

Notes:

- The 11 MB file is rejected in the browser before upload (`chosen.size > 10 * 1024 * 1024` in
  `app/static/index.html`) and on the server (`413 file_too_large` in `app/intake.py` / `app/main.py`).
  Caddy allows up to 12 MB, so the app's JSON message is what the phone shows.
- The Urdu font (239 kB) is bundled in `app/static/fonts/`, so it renders without Google Fonts.

## Step 3: record the results

Paste this table into issue #59 or the PR:

| Check | Android (model, browser) | iPhone (model, browser) | Notes |
|---|---|---|---|
| 1. `/health` HTTPS | | | |
| 2. Home loads | | | |
| 3. RTL + font | | | |
| 4. Upload file | | | |
| 5. Result page fits | | | |
| 6. Urdu explanation RTL | | | |
| 7. Language switch | | | |
| 8. Cleaned download | | | |
| 9. Link tab | | | |
| 10. Message tab | | | |
| 11. 11 MB -> 413 | | | |
| 12. Footer / disclaimer | | | |

Also note: date and time, network (4G/5G), URL tested, and the phone OS version.

## If something fails

```bash
gh issue create --repo Muhammad-Tauqir/safegate-ai --label qa-bug \
  --title "qa: <short description> (mobile)" \
  --body "Phone: <model, OS, browser>
Network: <4G/5G>
URL: https://<DOMAIN>/...
Steps: ...
Expected: ...
Actual: ...
Screenshot: ..."
```

Do not tick the done checks in #59 while any row fails. Link the `qa-bug` issues in #59.
