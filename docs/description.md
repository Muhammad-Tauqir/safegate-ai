# SafeGate AI — Submission Description

*An agentic security gateway for files, links and messages. Forward anything suspicious and get an explained verdict in Urdu or English, plus a cleaned copy of the file.*

## Objectives

SafeGate AI aims to give everyday users a simple way to check suspicious digital content before they open or trust it. Our goals for the hackathon:

- Detect common risky traits in files: type mismatches, macros, scripts, hidden text and prompt injection.
- Explain every verdict with evidence in plain English or Urdu.
- Return a disarmed, cleaned copy of supported Office and PDF files.
- Protect AI assistants from hidden instructions in documents.
- Show measurable self-improvement through Red Team versus Blue Team testing.
- Use an agentic loop to find blind spots and propose new detection rules.
- Be reachable through a web interface and a WhatsApp bot.

We also want to be honest. SafeGate says "No threats found," never "100% safe." Every result shows what was checked and what the user should do next.

## Problem

Malicious files spread through the channels people use every day: WhatsApp groups, email attachments and download links. Documents carry macros, scripts and disguised executables. Fake prize, BISP, bank and wallet messages trick users into clicking links or sharing OTPs, PINs and CNIC numbers.

Existing tools do not solve this well for non-technical users. Antivirus products often say only "blocked" or "threat detected," without explaining why, and mostly in English. Many users in Pakistan read Urdu and need a clear answer they can act on. Blocking is also not enough: people often need the document itself. They need a safe version, not just a refusal.

A newer risk makes this worse. Attackers hide instructions inside documents and web pages to manipulate AI assistants that read them. This is prompt injection, and most users cannot see it. The result is confusion, fear and lost time.

## Solution and AI Agents

SafeGate is a quarantine that content passes through before a user opens it. Users upload files on the web or forward content to a WhatsApp bot. SafeGate returns a verdict, evidence, explanation and, where possible, a cleaned copy.

AI agents handle specific jobs, while deterministic rules control the verdict:

- **Blue Team pipeline:** An isolated sandbox checks files for type mismatch, YARA matches, VBA macros and auto-execute triggers, PDF actions, embedded files, hidden text, suspicious metadata and prompt injection. Links and messages are checked for look-alike domains, new domains, redirects and scam patterns.
- **Scoring engine:** A rule-based scorer turns findings into a 0–100 score and one of three verdicts: High Risk, Suspicious or No Threats Found.
- **Explainer Agent:** An LLM turns structured evidence into a short explanation, top reasons and recommended actions in English or Urdu. It never receives raw file content, and it cannot change the verdict.
- **Disarm Engine:** For supported Office and PDF files, SafeGate removes macros, JavaScript, auto-actions, embedded files and hidden text, then re-scans the copy. It is offered only if no high or critical findings remain.
- **Red Team Agent:** An LLM plans harmless test attacks from a fixed allowlist of techniques. Code builds the samples, so no real malware is ever created.
- **Rule Agent and validator:** When Blue misses a sample, the LLM proposes a new YARA rule or pattern. The validator accepts it only if it catches the miss and causes zero false positives on the clean test set.
- **Scoreboard:** A live page shows detection rate, false-positive rate, rounds and learned rules, so judges can watch detection improve.

The core principle is **"AI explains, rules decide."** A malicious file cannot talk the AI into calling it safe.

## Technical Details

SafeGate is written in Python 3.11 with FastAPI and Uvicorn. File analysis runs in a separate Docker sandbox with no network access (`--network none`), a read-only filesystem, a non-root user, and CPU, memory, process and time limits. The sandbox writes a structured evidence JSON file; the app container scores it, calls the explainer and stores the result in SQLite.

Analyzers use python-magic for real file types, YARA for pattern matching, oletools for Office macros, pikepdf for PDF objects, and custom checks for hidden text and prompt injection. Link and message analysis use domain comparison, WHOIS checks and scam-pattern rules.

The Explainer calls Groq first, falls back to Google Gemini, and then to pre-written templates if both fail or return invalid output. Explanations are cached by file hash to reduce latency and API use. Rate limiting allows 10 scans per minute per IP, and uploaded files are deleted within one hour; only hashes and findings are stored. The web UI uses HTML, CSS and JavaScript with right-to-left Urdu support. Deployment uses Caddy for HTTPS on an Oracle Cloud free server, with a Render backup.

## Innovation

SafeGate combines deterministic security analysis with generative AI in a way that keeps the verdict trustworthy. The AI only explains; rules decide. The Red versus Blue loop goes further: AI plans tests, finds blind spots, proposes new rules and proves them against a clean set before use. This turns self-improvement into a measurable, visible process. Unlike antivirus tools that only block, SafeGate explains the reason, removes risky parts and returns a usable file. It treats prompt injection as a first-class threat and delivers advice in Urdu, making cybersecurity accessible to people who are usually left out.

## Impact

SafeGate helps students, parents, small business owners and Urdu speakers check content quickly and understand the risk. For Pakistan, where scams often imitate banks and government programmes, this reduces fraud and builds digital trust. It supports SDG 16, SDG 9 through self-improving security infrastructure, SDG 8, SDG 4 and SDG 10. The model is free for individuals, with future paid plans for small businesses and partnerships with banks and telecoms.
