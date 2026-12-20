# SafeGate AI

**An agentic security gateway for files, links, and messages.** Forward anything suspicious via Web UI or WhatsApp and receive an explained risk verdict in **Urdu** or **English**, plus a disarmed (cleaned) copy of the file.

> Pak Angels GenAI & Agentic AI Training — Cohort 12 Mid-Term Hackathon (18–20 Dec 2026)

---

## Table of Contents
- [What It Is](#what-it-is)
- [Demo & Video](#demo--video)
- [Features](#features)
- [Architecture Diagram](#architecture-diagram)
- [How AI Agents Are Used](#how-ai-agents-are-used)
- [Safety Design](#safety-design)
- [Setup (Local & Oracle VM)](#setup-local--oracle-vm)
- [Usage](#usage)
- [Evaluation Results](#evaluation-results)
- [Limitations](#limitations)
- [Future Work](#future-work)
- [Team](#team)

---

## What It Is

**SafeGate AI** protects everyday users and organizations from malicious files, phishing links, and scam messages—especially in **Urdu, Roman Urdu, and English**. Instead of giving an opaque "blocked" warning, it inspects content inside an isolated sandbox, disarms active threats (such as macros and embedded scripts), and explains the verdict clearly in the user's preferred language.

### Project Documents
- [prd.md](prd.md): Product Requirements Document (goals, scope, budget, timeline)
- [specs.md](specs.md): full technical specification (the source of truth for the build)
- [docs/architecture.png](docs/architecture.png): system architecture diagram (specs.md section 3)

---

## Demo & Video

- **Live Deployment:** `https://<YOUR-ORACLE-DOMAIN>` *(replace with live URL before submission)*
- **Health Check Endpoint:** `https://<YOUR-ORACLE-DOMAIN>/health`
- **Demo Video (3 min):** `<ADD-VIDEO-LINK-HERE>`
- **Presentation Slides:** `<ADD-SLIDES-LINK-HERE>`

---

## Features

- **Multi-Modal Threat Scanning:** Inspects uploaded files (PDF, Office docs, archives, text), suspicious URLs, and forwarded messages.
- **Bilingual Explained Verdicts (Urdu & English):** Translates technical security signals into clear, actionable advice in Urdu or English.
- **Content Disarm & Reconstruction (CDR):** Strips macros, active scripts, and hidden payloads to return a safe, cleaned copy of risky files.
- **WhatsApp Bot Integration:** Forward files, links, or text directly on WhatsApp and switch between English (`EN`) and Urdu (`UR`) seamlessly.
- **Autonomous Red-Team vs. Blue-Team Loop:** Continuously tests defenses with synthetic attacks and generates validated YARA detection rules with zero false positives (`FP = 0`).
- **Live Scoreboard & Web UI:** Interactive web interface for uploading files, viewing detailed scan reports, and tracking Red/Blue agent metrics.

---

## Architecture Diagram

![SafeGate AI Architecture](docs/architecture.png)

### Repository Layout

```text
app/          FastAPI service: API, orchestrator, scoring, explainer, link/message analysis, WhatsApp
  redteam/    Red Team runner, sample generators, Red Agent, Rule Agent
  static/     Web UI (upload, result, scoreboard)
sandbox/      Runs with NO network: file analyzers, disarm engine
  analyzers/  filetype, YARA, office, pdf, hidden text, prompt injection
  rules/      base/ (hand-written YARA) and learned/ (added by the Rule Agent)
testdata/     risky/ (harmless risky-looking samples) and clean/ (normal files)
scripts/      test data builder, evaluation, cleanup
docs/         architecture diagram (architecture.png), submission description, screenshots
```

---

## How AI Agents Are Used

SafeGate AI coordinates four specialized agents across defense, explanation, and continuous self-improvement:

1. **Blue Agent (Orchestrator & Static Analyzers):** Coordinates file-type verification, YARA scanning, Office/PDF inspection, hidden-text checks, prompt-injection detection, and risk scoring.
2. **Explainer Agent (LLM):** Converts raw analyzer findings and risk scores into plain-language explanations and safety recommendations in **Urdu** or **English**.
3. **Red Agent (Adversarial Tester):** Generates safe, synthetic adversarial test samples (obfuscated lures, prompt injections, risky document structures) to probe detection gaps.
4. **Rule Agent & Validator:** Drafts new YARA rules from missed Red Agent samples and validates every rule against clean and risky datasets—promoting a rule only when false positives equal zero (`FP = 0`).

---

## Safety Design

- **Zero-Network Sandbox (`NetworkMode: none`):** All untrusted files are analyzed inside ephemeral Docker containers with networking completely disabled (`docker inspect` confirms `NetworkMode: none`) and running as non-root (`uid 1000`).
- **Automatic TTL Cleanup:** Uploaded and processed job files in `/data/jobs/<id>` are automatically deleted after their Time-To-Live (TTL) expires.
- **File Disarm Engine:** Removes active elements (macros, JavaScript, embedded actions) rather than relying solely on blocklists.
- **Abuse & Secret Protection:** Enforces per-client rate limiting (`RATE_LIMIT_PER_MIN=10`), keeps port `8000` internal behind Caddy HTTPS, and stores zero API keys in the repository.

---

## Setup (Local & Oracle VM)

### 1. Local Development Setup (No Docker)

Prerequisites: Python 3.11+ and Git.

```bash
git clone https://github.com
cd safegate-ai

python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements-dev.txt
cp .env.example .env   # Add your LLM / API keys in .env

uvicorn app.main:app --reload
```

Verify locally:
- Health check: `http://localhost:8000/health`
- Interactive API docs: `http://localhost:8000/docs`
- Run unit/contract tests: `pytest`

### 2. Local Sandbox Image Build (Optional for Full File Scanning)

```bash
docker build -t safegate-sandbox:latest ./sandbox
pytest tests/test_sandbox_image.py -v
```

### 3. Production Deployment on Oracle Cloud VM (Docker + Caddy HTTPS)

Architecture: **Caddy (HTTPS on 80/443) → FastAPI App (internal port 8000) → Ephemeral Sandbox Containers**.

```bash
git clone https://github.com
cd safegate-ai

cp .env.example .env                             # Fill in API keys, DOMAIN, and DOCKER_GID
sudo install -d -o 1000 -g 1000 -m 750 /data     # Create shared jobs & SQLite directory

docker build -t safegate-sandbox:latest ./sandbox
docker compose up -d --build
```

Verify Oracle deployment:
```bash
curl -i https://$DOMAIN/health
```

> **Operational Notes:**
> - `/data` uses the same path on the Oracle VM host and inside the app container so the host Docker daemon can mount `-v /data/jobs/<id>` into sandbox containers.
> - Keep `FORWARDED_ALLOW_IPS=*` in `.env` and leave port `8000` unpublished so Caddy enforces accurate per-client rate limits via `X-Forwarded-For`.
> - Do not delete the `caddy_data` Docker volume, as it stores Let's Encrypt TLS certificates.

---

## Usage

### Web UI
1. Open `http://localhost:8000` (or `https://$DOMAIN` on Oracle).
2. Upload a suspicious file, paste a URL, or enter a suspicious message.
3. Choose **English** or **Urdu** to view the explained risk verdict and download the cleaned file.
4. Open the **Scoreboard** view to inspect Red Team rounds and learned YARA rules.

### REST API Examples

Check service health:
```bash
curl http://localhost:8000/health
```

Scan a suspicious URL:
```bash
curl -X POST http://localhost:8000/api/scan/url \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example-login-verify.test", "lang": "en"}'
```

View active and learned rules:
```bash
curl http://localhost:8000/api/rules
```

### WhatsApp Bot
Send any file, link, or forwarded message to the configured SafeGate WhatsApp number. Reply with `UR` or `EN` to switch explanation languages.

---

## Evaluation Results

- **Sandbox Isolation:** Verified `NetworkMode: none` and non-root execution (`uid 1000`) on all file analysis containers.
- **False Positive Control:** Rule Validator enforces `FP = 0` across clean benchmark files (`testdata/clean/`) before activating any learned YARA rule.
- **Bilingual & Scam Coverage:** Tested against phishing URLs, macro-enabled documents, hidden-text PDFs, and Urdu/Roman Urdu social-engineering lures (`testdata/risky/`).
- **Test Suite:** Verified via automated `pytest` contract, API, and sandbox integration tests.

---

## Limitations

- Dynamic behavioral execution (running full Windows/Linux binaries in a GUI VM) is out of scope; analysis focuses on static inspection, structural parsing, YARA rules, and CDR disarming.
- Docker-socket mounting on a single VM is a deliberate hackathon deployment trade-off (`specs.md` Section 11).
- Scanned files are constrained by upload size limits and per-IP rate limits (`10 scans/min`).

---

## Future Work

- Multi-worker queue architecture with rootless Podman/gVisor sandboxing to remove host Docker socket dependency.
- Expanded OCR and voice-note transcription for Urdu scam detection on WhatsApp.
- Enterprise admin dashboard with custom organizational YARA policy management.

---

## Team

| Role | GitHub / Name | Responsibility |
|---|---|---|
| R1 Team Leader + Backend | `Muhammad-Tauqir` | FastAPI backend, orchestrator, Oracle deployment |
| R2 Scanning + Disarm | — | Isolated Docker sandbox, analyzers, CDR disarm engine |
| R3 AI Agents | — | Explainer Agent (Urdu/English), Red Agent, Rule Agent |
| R4 Frontend + WhatsApp | — | Web UI, Scoreboard, WhatsApp integration |
| R5 Docs + Presentation | `aqsasaeed1082` | README, technical documentation, demo script & slides |
| R6 Testing + Links | — | URL/message analysis, test suite, evaluation |

---

## Notes for Contributors

