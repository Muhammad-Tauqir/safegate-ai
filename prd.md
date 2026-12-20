# SafeGate AI — Product Requirements Document

| | |
|---|---|
| **Product** | SafeGate AI, an agentic security gateway for files, links and messages |
| **Event** | Pak Angels GenAI & Agentic AI Training, Cohort 12 Mid-Term Hackathon |
| **Organisers** | Pak Angels · iCodeGuru (Technical Lead) · ASPIRE Pakistan |
| **Timeline** | Fri 18 Dec 2026, 8:00 PM PKT → Sun 20 Dec 2026, 11:59 PM PKT |
| **Track** | Automation (Cybersecurity × Generative & Agentic AI) |
| **Team size** | 4–6 members (including Team Leader) |
| **Version** | v1.1, 18 Dec 2026 |
| **Status** | Approved for build |

---

## Table of Contents
1. [Overview](#1-overview)
2. [Problem Statement](#2-problem-statement)
3. [Goals, Non-Goals & Success Metrics](#3-goals-non-goals--success-metrics)
4. [Target Users](#4-target-users)
5. [Functional Requirements](#5-functional-requirements)
6. [Non-Functional Requirements](#6-non-functional-requirements)
7. [System Architecture](#7-system-architecture)
8. [Tools & Technologies](#8-tools--technologies)
9. [User Flows](#9-user-flows)
10. [Scope & Release Plan](#10-scope--release-plan)
11. [Finance & Budget](#11-finance--budget)
12. [SDG Alignment](#12-sdg-alignment)
13. [Team, Timeline & Milestones](#13-team-timeline--milestones)
14. [Risks, Assumptions & Mitigations](#14-risks-assumptions--mitigations)
15. [Presentation Video & Submission](#15-presentation-video--submission)

---

## 1. Overview

SafeGate AI is a quarantine that every suspicious file, link or message goes through before the user opens it. Users upload on the web or forward to a WhatsApp bot. **Blue Team AI agents** analyse the item in an isolated sandbox and explain the verdict in simple **Urdu or English**. Risky content is removed and a **cleaned copy** is returned. **Red Team AI agents** keep generating harmless test attacks, and each successful evasion becomes a new detection rule, tracked on a **live scoreboard**.

**One-line pitch:**
> *"Forward anything suspicious, and get an explained verdict in Urdu plus a cleaned file back."*

**Why it's a Generative & Agentic AI project:**
- **Explainer Agent:** an LLM turns technical evidence into plain-language Urdu/English explanations.
- **Red Team Agent:** an LLM plans new harmless test attacks to find blind spots.
- **Rule Agent:** an LLM writes new detection rules from missed cases, which are validated automatically.
- **Prompt-injection defence:** protects AI assistants (including our own) from hidden instructions in files.

---

## 2. Problem Statement

1. **Malicious files spread through everyday channels.** WhatsApp, email and downloads deliver documents with macros, scripts and disguised executables.
2. **Scams target non-technical users.** Fake prize, BISP, bank and wallet messages trick people into clicking links or sharing OTPs and PINs.
3. **Security tools don't explain themselves.** Antivirus says "blocked" or "threat detected" without saying why, and only in English.
4. **A new attack surface: AI assistants.** Attackers hide instructions inside documents and web pages (prompt injection) to manipulate AI tools that read them.
5. **Blocking isn't enough.** Users often *need* the document. They need a safe version, not just a refusal.

**Opportunity:** combine deterministic security analysis with GenAI explanation, and use agentic red-versus-blue testing to keep the detector improving.

---

## 3. Goals, Non-Goals & Success Metrics

### 3.1 Goals
- **G1:** Detect common risky traits in files (type mismatch, macros, scripts, hidden text, prompt injection).
- **G2:** Explain every verdict with evidence in plain Urdu or English.
- **G3:** Return a disarmed, cleaned copy for supported formats.
- **G4:** Show measurable self-improvement through Red vs Blue testing.
- **G5:** Be reachable via web and WhatsApp.

### 3.2 Non-Goals (for the hackathon)
- Not a full antivirus replacement and no live malware detonation (dynamic analysis).
- No real malware is created or handled. Red Team samples are harmless.
- No guarantee of safety. The system says **"No threats found,"** never "100% safe."
- No mobile app and no browser extension (future work).

### 3.3 Success Metrics (demo targets)

| Metric | Target |
|---|---|
| Detection rate on the internal risky test set | ≥ 90% |
| False positive rate on the clean test set | ≤ 5% |
| Time to verdict (file under 5 MB) | < 15 seconds |
| Supported disarm formats | .docx/.docm, .xlsx/.xlsm, .pdf |
| Languages | English, Urdu (Roman Urdu if time allows) |
| Scoreboard improvement shown live | At least one evasion → rule → re-test loop |
| Uptime during judging | 100% (backup deployment ready) |

---

## 4. Target Users

### 4.1 Personas

| Persona | Description | Need |
|---|---|---|
| **Ayesha, student** | Gets assignment files and links on WhatsApp groups | "Is this file safe to open?" |
| **Rashid Sahib, retired parent** | Gets "you won a prize" or BISP messages, mostly reads Urdu | A simple Urdu answer and what to do |
| **Bilal, small business owner** | Receives invoices and CVs by email | A clean copy of the document, not just a block |
| **Sara, AI power user** | Feeds documents to ChatGPT or Claude | Know whether a file contains hidden instructions for AI tools |
| **Hackathon judge** | Evaluates innovation and execution | See AI agents working and measurable results |

### 4.2 User Stories
- **US1:** As a user, I can upload a file and get a risk verdict with reasons.
- **US2:** As an Urdu speaker, I can read the explanation in Urdu.
- **US3:** As a user, I can download a cleaned copy with risky parts removed.
- **US4:** As a WhatsApp user, I can forward a file or link to a bot and get a reply.
- **US5:** As a user, I'm warned if a document contains hidden instructions aimed at AI tools.
- **US6:** As a user, I can paste a link or message and learn whether it's likely a scam.
- **US7:** As a judge or admin, I can watch Red vs Blue testing and the detection score improve.

---

## 5. Functional Requirements

**Priority:** `P0` = MVP (must work in the demo) · `P1` = should have · `P2` = nice to have

### 5.1 Intake

| ID | Requirement | Priority |
|---|---|---|
| F-IN-1 | Web drag-and-drop upload (max 10 MB) | P0 |
| F-IN-2 | Paste a URL or message text on the web | P1 |
| F-IN-3 | WhatsApp bot accepts documents, links and text | P1 |
| F-IN-4 | WhatsApp bot accepts screenshots (OCR) | P2 |
| F-IN-5 | Language selection (EN / UR) | P0 |

### 5.2 File Analysis (Blue Team)

| ID | Requirement | Priority |
|---|---|---|
| F-FA-1 | Detect the real file type with magic bytes and compare it to the extension | P0 |
| F-FA-2 | Run YARA rules against the file and its extracted text | P0 |
| F-FA-3 | Detect VBA macros and auto-execute triggers in Office files | P0 |
| F-FA-4 | Detect JavaScript, OpenAction, Launch and EmbeddedFile in PDFs | P0 |
| F-FA-5 | Detect hidden text (white or tiny fonts, zero-width chars, hidden comments, metadata) | P0 |
| F-FA-6 | Detect prompt-injection patterns aimed at AI tools | P0 |
| F-FA-7 | Compute SHA-256 hash and file metadata | P0 |
| F-FA-8 | All analysis runs in a container with no network access | P0 |

### 5.3 Verdict & Explanation

| ID | Requirement | Priority |
|---|---|---|
| F-VE-1 | Rule-based risk score (0–100) and level: High Risk / Suspicious / No Threats Found | P0 |
| F-VE-2 | Evidence list with each finding, its severity and location | P0 |
| F-VE-3 | LLM turns the structured evidence into a plain-language explanation (EN/UR) | P0 |
| F-VE-4 | The LLM never changes the verdict and never receives raw file content | P0 |
| F-VE-5 | Recommended next actions for the user | P0 |
| F-VE-6 | Fallback template explanation if the LLM is unavailable | P0 |

### 5.4 Disarm & Rebuild

| ID | Requirement | Priority |
|---|---|---|
| F-DR-1 | Remove macros from Office files (.docm → .docx, .xlsm → .xlsx) | P0 |
| F-DR-2 | Remove JavaScript, auto-actions and embedded files from PDFs | P0 |
| F-DR-3 | Remove hidden text and zero-width characters | P1 |
| F-DR-4 | Optionally flatten a PDF to images ("maximum safety") | P2 |
| F-DR-5 | Re-scan the cleaned file to confirm it's clean before offering it | P0 |

### 5.5 Link & Message Analysis

| ID | Requirement | Priority |
|---|---|---|
| F-LM-1 | Detect look-alike domains for known brands (Easypaisa, JazzCash, banks, BISP) | P1 |
| F-LM-2 | Check domain age via WHOIS (cached) | P1 |
| F-LM-3 | Unwrap URL shorteners and redirects | P1 |
| F-LM-4 | Detect scam patterns (urgency, OTP/PIN/CNIC requests, prize claims) | P1 |

### 5.6 Red vs Blue Self-Improvement

| ID | Requirement | Priority |
|---|---|---|
| F-RB-1 | Red Team agent generates harmless test samples from an allowlist of techniques | P1 |
| F-RB-2 | Run each sample through Blue and record caught or missed | P1 |
| F-RB-3 | For a miss, an AI agent proposes a new YARA or heuristic rule | P2 |
| F-RB-4 | Accept the proposed rule only if it catches the miss and causes no false positives on the clean set | P1 |
| F-RB-5 | Live scoreboard: detection rate, false-positive rate, rules added, rounds | P1 |

### 5.7 Dashboard

| ID | Requirement | Priority |
|---|---|---|
| F-DB-1 | Scan result page (verdict, evidence, explanation, download) | P0 |
| F-DB-2 | Recent scans list | P1 |
| F-DB-3 | Red vs Blue scoreboard page with charts | P1 |

---

## 6. Non-Functional Requirements

| Area | Requirement |
|---|---|
| **Security** | Sandbox container uses `--network none`, a read-only filesystem except `/tmp`, a non-root user, and CPU (1), memory (512 MB) and time (30 s) limits. No secrets inside the sandbox. |
| **AI Safety** | The LLM receives only structured evidence (JSON). File text is never put into a prompt as instructions. The output is validated and the verdict field comes from the rule engine only. |
| **Red Team Safety** | Techniques come only from an allowlist. Code (not the LLM) builds samples, with benign payloads only. Samples never leave SafeGate's environment. |
| **Privacy** | Uploaded and cleaned files are deleted within 1 hour. Only hashes and findings are stored. No file content is sent to third-party APIs. |
| **Performance** | Verdict in under 15 seconds for files under 5 MB. Upload limit 10 MB. Rate limit 10 scans/min per IP. |
| **Reliability** | Template fallback if the LLM fails. Cached demo results. Backup deployment on Render. |
| **Honesty** | Wording is never "safe" or "100% safe", always "No threats found," with a disclaimer on every result. |
| **Usability** | Works on mobile browsers. Urdu text renders right-to-left with a proper font (e.g. Noto Nastaliq Urdu). |
| **Reproducibility** | One-command setup (`docker compose up`) and a README with step-by-step instructions. |

---

## 7. System Architecture

### 7.1 High-Level Diagram

```
 [Web UI]      [WhatsApp via Twilio sandbox]
     \               /
      v             v
   Caddy (HTTPS, yourname.duckdns.org)
           |
        FastAPI (API + webhook)
           |
   +-------+---------------------------+
   |                                   |
 Orchestrator (Blue pipeline)     Red Team runner
   |                                   |  - Red Agent (LLM plans tests)
 Sandbox container (--network none)    |  - Generators (build harmless samples)
   - filetype / YARA / oletools        |  - Rule Agent (LLM proposes rules)
   - PDF / hidden-text / injection     |  - Validator (clean-set FP check)
   - disarm + re-scan                  |
   |                                   |
 Rule-based scorer ---> Verdict JSON <-+
           |
   Explainer Agent (LLM: Groq, Gemini fallback, template fallback)
           |
   SQLite (scans, findings, rules, rounds)
```

### 7.2 Processing Pipeline
1. **Intake:** save the upload under a random job ID (no original extension on disk).
2. **Sandbox analysis:** all analyzers run and write `evidence.json`.
3. **Scoring:** deterministic weights produce the score and verdict.
4. **Disarm:** build the cleaned file, then re-scan it.
5. **Explain:** the LLM writes the Urdu/English explanation from evidence only, validated against the verdict.
6. **Persist & respond:** save to the DB and return the result to the web or WhatsApp.
7. **Cleanup:** files deleted after 60 minutes.

### 7.3 Key Design Principle
> **"AI explains, rules decide."** The verdict is computed by deterministic code, so a malicious file cannot talk the AI into calling it safe.

---

## 8. Tools & Technologies

| Layer | Technology | Purpose |
|---|---|---|
| Language | Python 3.11 | All services |
| Backend | FastAPI, Uvicorn | REST API, webhook, static frontend |
| File type | python-magic (libmagic) | Real file type via magic bytes |
| Pattern matching | yara-python | Detection rules |
| Office analysis | oletools (olevba), python-docx, openpyxl | Macros, hidden text, external links |
| PDF analysis | pikepdf, pypdf | JavaScript, auto-actions, embedded files, cleaning |
| Link analysis | tldextract, rapidfuzz, python-whois, httpx | Look-alike domains, domain age, redirects |
| OCR | Tesseract (pytesseract) + Urdu language pack | Screenshot text |
| Generative AI | Groq API (primary), Google Gemini (fallback) | Explainer, Red Team and Rule agents |
| Isolation | Docker (`--network none`) | Sandbox |
| Hosting | Oracle Cloud Always Free (Arm) | Main server |
| DNS & HTTPS | DuckDNS, Caddy (Let's Encrypt) | Public URL with TLS |
| Backup hosting | Render (free tier) | Failover |
| Messaging | Twilio WhatsApp Sandbox | WhatsApp bot |
| Database | SQLite (SQLModel) | Scans, findings, rules, rounds |
| Frontend | HTML, CSS, JavaScript, Chart.js | Web UI and scoreboard |
| Version control | GitHub | Code hosting and collaboration |
| Presentation | Google Slides, Zoom | Slides and video recording |

---

## 9. User Flows

### Flow A: Web File Scan (P0)
1. The user opens the site, selects Urdu and uploads hidden_white.docx.
2. The file goes into the sandbox, which runs the checks.
3. The scorer produces **High Risk (score 80)** from the evidence list (hidden text + prompt-injection findings).
4. The explainer writes, in Urdu, why the file is risky and what to do.
5. The user sees the verdict and clicks **"Download cleaned copy"** (disarmed, re-scanned, no high/critical findings remain).

### Flow B: WhatsApp (P1)
1. The user forwards a file or link to the SafeGate number.
2. The webhook downloads the media and runs the same pipeline.
3. The bot replies with the verdict, top 3 reasons and a link to the cleaned file.
4. The user can send "EN" or "UR" to switch language.

### Flow C: Link / Message Check (P1)
1. The user pastes a suspicious SMS or URL.
2. The system checks for look-alike domains, domain age, redirects and scam patterns.
3. The user gets a verdict with reasons and advice (e.g. "Real banks never ask for your OTP").

### Flow D: Red vs Blue Round (P1)
1. An admin clicks **"Run Round."**
2. The Red Agent plans N harmless test cases, and generators build them.
3. Blue scans each one, and the scoreboard updates with what was caught and missed.
4. For each miss, the Rule Agent proposes a rule, which is validated against the clean set.
5. Accepted rules are added, the misses are re-tested, and **the detection rate goes up.**

---

## 10. Scope & Release Plan

| Phase | Contents |
|---|---|
| **MVP (P0)** | Web upload, file analysis, scoring, Urdu/English explanation, disarm for Office and PDF, sandbox, fallback |
| **Should (P1)** | WhatsApp bot, link and message analysis, Red vs Blue with prepared cases, scoreboard |
| **Nice (P2)** | Automatic rule generation, OCR screenshots, PDF flattening, Roman Urdu |
| **Future** | Voice-note scam analysis, browser extension, email add-in, API for small businesses, community threat feed |

**Out of scope:** dynamic malware detonation, native mobile apps, legacy .doc/.xls rebuilding (users are advised to convert these instead).

---

## 11. Finance & Budget

### 11.1 Hackathon Build Cost

| Component | Service | Plan | Cost (PKR) |
|---|---|---|---|
| Server hosting | Oracle Cloud | Always Free (Arm, 2 OCPU / 12 GB) | 0 |
| Domain + HTTPS | DuckDNS + Caddy (Let's Encrypt) | Free | 0 |
| LLM (explanations, agents) | Groq API / Google Gemini | Free tier | 0 |
| WhatsApp messaging | Twilio WhatsApp Sandbox | Free sandbox | 0 |
| Backup hosting | Render | Free tier | 0 |
| Code hosting | GitHub | Free | 0 |
| Analysis libraries | YARA, oletools, pikepdf, Tesseract, etc. | Open source | 0 |
| Database | SQLite | Open source | 0 |
| Video recording | Zoom | Free | 0 |
| **Total** | | | **0** |

### 11.2 Cost Controls
- No credit card attached to any API, so going over a limit returns an error instead of a bill.
- Explanations are cached by file hash to reduce LLM calls.
- Template fallback when free LLM limits are reached.
- WHOIS results cached for 24 hours.
- Files auto-deleted, so storage stays within free limits.

### 11.3 Costs After the Hackathon (to scale beyond free tiers)

| Item | Why it's needed | Cost type |
|---|---|---|
| WhatsApp Business API (production number) | Public bot beyond the sandbox | Per message, set by Meta |
| Paid LLM tier | Higher limits, no data used for training | Per token |
| Paid VM / larger instance | More users, faster scans | Monthly |
| Custom domain | Branding and trust | Yearly |
| Threat intelligence feeds (optional) | Better detection | Subscription |

### 11.4 Sustainability / Business Model
- **Free for individuals:** web and WhatsApp scanning with daily limits.
- **SME plan:** email-attachment scanning, API access, team dashboard (monthly subscription).
- **Partnerships:** banks, telecoms and fintechs offering SafeGate to customers as anti-scam protection.
- **Education:** free awareness tool for universities and schools.

---

## 12. SDG Alignment

| SDG | How SafeGate AI contributes |
|---|---|
| **SDG 9: Industry, Innovation & Infrastructure** | Makes digital infrastructure more secure and uses agentic AI that tests and improves itself |
| **SDG 16: Peace, Justice & Strong Institutions** | Helps reduce fraud and scams that impersonate government programmes (e.g. BISP) and banks |
| **SDG 8: Decent Work & Economic Growth** | Protects small businesses from file-based attacks and financial fraud |
| **SDG 4: Quality Education** | Teaches users *why* something is risky, in Urdu, which builds digital literacy |
| **SDG 10: Reduced Inequalities** | Makes cybersecurity accessible to non-English speakers and non-technical users |

---

## 13. Team, Timeline & Milestones

### 13.1 Roles

| Role | Member | Responsibilities |
|---|---|---|
| R1 Team Leader + Backend | _TBD_ | Registration, FastAPI, orchestrator, DB, Oracle deployment, final submission |
| R2 Scanning + Disarm | _TBD_ | Sandbox, file analyzers, YARA rules, disarm engine (5.2, 5.4) |
| R3 AI Agents | _TBD_ | Explainer, prompt-injection analyzer, Red Agent, Rule Agent (5.3, 5.6) |
| R4 Frontend + WhatsApp | _TBD_ | Web UI, Urdu RTL, scoreboard, Twilio bot |
| R5 Docs + Presentation | _TBD_ | PRD, README, slides, architecture diagram, video editing |
| R6 Testing + Links | _TBD_ | Test datasets, evaluation, link and message analysis (5.5) |

> With a team of 4, R1 also takes R5, and R6's work is split between R2 and R3.

### 13.2 Milestones

| Milestone | Deadline (PKT) |
|---|---|
| M0 Setup done (server, HTTPS, keys, repo) | Fri 18 Dec, 8:00 PM |
| M1 Upload → scan → JSON working | Sat 19 Dec, 2:00 AM |
| **Team and project registration** | **Sat 19 Dec, 12:00 noon** (slides say 11 PM, use the earlier one) |
| M2 Full P0 flow live on the server | Sat 19 Dec, 9:00 PM |
| M3 P1 features (Red vs Blue, WhatsApp, links) | Sun 20 Dec, 10:00 AM |
| Team member joining closes | Sun 20 Dec, 2:00 PM |
| M4 Feature freeze | Sun 20 Dec, 4:00 PM |
| M5 Slide deck ready | Sun 20 Dec, 6:00 PM |
| M6 Video recorded (Zoom) | Sun 20 Dec, 8:00 PM |
| M7 All links checked in incognito | Sun 20 Dec, 9:30 PM |
| **M8 Submission** | **Sun 20 Dec, 10:00 PM (deadline 11:59 PM)** |

---

## 14. Risks, Assumptions & Mitigations

### 14.1 Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Oracle capacity or signup failure | No hosting | Set up early, with Render as a backup |
| LLM rate limit during the demo | No explanations | Template fallback, cached demo results, Gemini backup key |
| LLM prompt-injected by a file | Wrong explanation | Evidence-only prompts, verdict set by rules, output validation |
| Auto-generated rules cause false positives | Credibility | Validate against the clean set, human approval toggle |
| Scope creep | Unfinished MVP | Strict P0 first, feature freeze Sunday 4 PM |
| WhatsApp sandbox issues | Weaker demo | Web flow is the primary demo, WhatsApp is a bonus |
| Venue or internet failure | Demo fails | Pre-recorded demo inside the video |
| Links not viewable by judges | Submission rejected | "Anyone with the link" sharing, incognito test |
| Wrong email at registration | No certificate marks | Use the exact course-registered email |
| Pre-built code not allowed | Disqualification | Only infrastructure setup before the start, and confirm with mentors |

### 14.2 Assumptions
- The team has Python skills.
- Free tiers (Oracle, Groq, Gemini, Twilio sandbox) stay available during the event.
- The Twilio sandbox is enough for the WhatsApp demo.
- Judges evaluate from the submitted links and the video.

---

## 15. Presentation Video & Submission

### 15.1 Presentation Video (Urdu or English, target 4.5 min, never over 5)

| Time | Segment | Content |
|---|---|---|
| 0:00–0:30 | Title & Problem | Project name, team, problem statement |
| 0:30–1:00 | Solution | SafeGate AI overview, SDG alignment |
| 1:00–1:30 | Tech Stack & Diagram | High-level architecture, AI agents explained |
| 1:30–3:30 | Live Demo | Fake invoice → Urdu verdict · hidden AI instruction → cleaned file · Red vs Blue round · WhatsApp reply |
| 3:30–4:15 | Team Contributions | Each member speaks ~10 seconds about what they built |
| 4:15–4:30 | Impact & Close | Future work, thank you |

**Recording:** Zoom with screen share, every member's camera on during the contributions segment. Upload to YouTube (unlisted) or Google Drive.

### 15.2 Slide Deck Outline (Google Slides, all members listed)
1. Title: SafeGate AI + team members
2. Problem statement
3. Solution overview
4. How it works (pipeline)
5. AI agents (Explainer, Red, Rule)
6. High-level architecture diagram
7. Tools & technologies
8. Demo screenshots
9. Results (detection rate, false-positive rate, scoreboard)
10. Finance & sustainability
11. SDG alignment & impact
12. Team contributions & thank you

### 15.3 Submission Checklist (all links must be viewable by anyone)
- [ ] **Deployment link:** https://yourname.duckdns.org (backup: Render URL)
- [ ] **Code link:** public GitHub repo with README
- [ ] **Presentation slides link:** Google Slides, all team members listed, "Anyone with the link can view"
- [ ] **PRD link:** this document (finance, requirements, tools and technologies, scope)
- [ ] **Presentation video link:** YouTube (unlisted) or Google Drive, viewable by anyone
- [ ] Registered with the exact course email (needed for certificate marks)
- [ ] Every link tested in an incognito window
- [ ] Submitted by Sun 10:00 PM PKT (deadline 11:59 PM)

---

*SafeGate AI · PRD v1.1 · 18 Dec 2026*
