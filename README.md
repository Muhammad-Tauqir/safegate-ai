# SafeGate AI

<p align="center">
  <img src="docs/brand/hero.png" alt="SafeGate AI — Web Upload and WhatsApp Bot for files, links and messages" width="720">
</p>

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

**SafeGate AI** protects everyday users and organizations from malicious files, phishing links, and scam messages—with detection patterns covering **English, Urdu, and Roman Urdu**. Instead of giving an opaque "blocked" warning, it inspects content inside an isolated sandbox, disarms active threats (such as macros and embedded scripts), and explains the verdict clearly in **English or Urdu**.

### Project Documents
- [prd.md](prd.md): Product Requirements Document (goals, scope, budget, timeline)
- [specs.md](specs.md): full technical specification (the source of truth for the build)
- [docs/architecture.png](docs/architecture.png): system architecture diagram (specs.md section 3)

---

## Demo & Video

- **Live Deployment:** https://safegate-ai.duckdns.org
- **Health Check Endpoint:** https://safegate-ai.duckdns.org/health
- **Demo Video (3 min):** _Pending recording (#52)_
- **Presentation Slides:** [docs/SafeGate_AI_Hackathon_Presentation.pptx](docs/SafeGate_AI_Hackathon_Presentation.pptx)

---

## Features

- **Multi-Modal Threat Scanning:** Inspects uploaded files (PDF, Office documents, text, and file-type mismatches), suspicious URLs, and forwarded messages.
- **Bilingual Explained Verdicts (Urdu & English):** Translates technical security signals into clear, actionable advice in Urdu or English.
- **Content Disarm & Reconstruction (CDR):** Strips macros, active scripts, and hidden payloads to return a safe, cleaned copy of risky files.
- **WhatsApp Bot Integration:** Forward files, links, or text directly on WhatsApp and switch between English (`EN`) and Urdu (`UR`) seamlessly.
- **Red-Team vs. Blue-Team Learning Loop:** Continuously tests defenses with safe synthetic attacks; missed samples feed a Rule Agent that drafts YARA or regex rules validated for zero false positives (`FP = 0`) on the clean set (auto-accepted when `AUTO_ACCEPT_RULES=true`, otherwise pending admin approval).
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
4. **Rule Agent & Validator:** Drafts a YARA or regex rule from a missed Red Agent sample and validates it against that sample and clean fixtures (`testdata/clean/`), rejecting false positives. Rules are activated automatically only when `AUTO_ACCEPT_RULES=true`; otherwise they stay pending for admin approval.

---

## Safety Design

- **Zero-Network Sandbox (`NetworkMode: none`):** All untrusted files are analyzed inside ephemeral Docker containers with networking completely disabled (`docker inspect` confirms `NetworkMode: none`) and running as non-root (`uid 1000`).
- **Scheduled TTL Cleanup:** A 15-minute cron job (`scripts/cleanup.py`) deletes uploaded and processed job files in `/data/jobs/<id>` after `JOB_TTL_MINUTES` (default 60); the download endpoint also returns 404 once the TTL has passed.
- **File Disarm Engine:** Removes active elements (macros, JavaScript, embedded actions) rather than relying solely on blocklists.
- **Abuse & Secret Protection:** Enforces per-client rate limiting (`RATE_LIMIT_PER_MIN=10`), keeps port `8000` internal behind Caddy HTTPS, and stores zero API keys in the repository.

---

## Setup (Local & Oracle VM)

### 1. Local Development Setup (No Docker)

Prerequisites: Python 3.11+ and Git.

```bash
git clone https://github.com/Muhammad-Tauqir/safegate-ai.git
cd safegate-ai

python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Windows cmd:
.venv\Scripts\activate.bat
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements-dev.txt
cp .env.example .env   # set APP_ENV=dev locally, then add your LLM / API keys

uvicorn app.main:app --reload
```

> **Local `.env` note:** `.env.example` is configured for production (`APP_ENV=prod`). For local runs, set `APP_ENV=dev` in `.env` so the app starts with the example settings and exposes `/docs`. Without the sandbox container, you can still test `/health`, `/docs`, URL scans, and message scans.

Verify locally:
- Health check: `http://localhost:8000/health`
- Interactive API docs: `http://localhost:8000/docs`
- Run unit/contract tests: `pytest`

### 2. Local Sandbox Image Build (Optional for Full File Scanning)

Full file scanning requires Docker and the sandbox image:

```bash
docker build -t safegate-sandbox:latest ./sandbox
pytest tests/test_sandbox_image.py -v
```

### 3. Production Deployment on Oracle Cloud VM (Docker + Caddy HTTPS)

Prerequisites: Docker with the Compose plugin, a DuckDNS/domain name pointing at the VM, and ports 80/443 open. See `specs.md` Section 11 for the full VM checklist.

Architecture: **Caddy (HTTPS on 80/443) → FastAPI App (internal port 8000) → Ephemeral Sandbox Containers**.

```bash
git clone https://github.com/Muhammad-Tauqir/safegate-ai.git
cd safegate-ai

cp .env.example .env                             # Fill in API keys, DOMAIN, DOCKER_GID, BASE_URL, and a strong ADMIN_TOKEN
# ADMIN_TOKEN must be at least 16 characters and not "change-me" (e.g. openssl rand -hex 32)
sudo install -d -o 1000 -g 1000 -m 750 /data     # Create shared jobs & SQLite directory

docker build -t safegate-sandbox:latest ./sandbox
docker compose up -d --build

# Install the TTL cleanup cron (crontab -e):
# */15 * * * * cd ~/safegate-ai && docker compose exec -T app python scripts/cleanup.py >> ~/cleanup.log 2>&1
```

Verify Oracle deployment:
```bash
DOMAIN=$(grep '^DOMAIN=' .env | cut -d= -f2)
curl -i "https://$DOMAIN/health"
```

> **Operational Notes:**
> - `/data` uses the same path on the Oracle VM host and inside the app container so the host Docker daemon can mount `-v /data/jobs/<id>` into sandbox containers.
> - Keep `FORWARDED_ALLOW_IPS=*` in `.env` and leave port `8000` unpublished so Caddy enforces accurate per-client rate limits via `X-Forwarded-For`.
> - Do not delete the `caddy_data` Docker volume, as it stores Let's Encrypt TLS certificates.

---

## Usage

### Web UI
1. Open `http://localhost:8000` (or https://safegate-ai.duckdns.org on the live deployment).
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

View active and learned rules (admin token required):
```bash
curl http://localhost:8000/api/rules \
  -H "X-Admin-Token: $ADMIN_TOKEN"
```

### WhatsApp Bot
Send any file, link, or forwarded message to the configured SafeGate WhatsApp number. Reply with `UR` or `EN` to switch explanation languages.

---

## Evaluation Results

Full results: [docs/eval_results.md](docs/eval_results.md).

- **Detection (risky set):** 14/15 techniques (93.3%) — target ≥ 90%.
- **False positives (clean set):** 1/26 (3.8%) — target ≤ 5%; the one flag is the documented `academic_prompt_injection.docx` near-miss (SUSPICIOUS), with 0/25 unexpected clean false positives.
- **Known gap:** `pdf_embedded_file` emits `PDF_EMBEDDED_FILE` but scores 15 → `NO_THREATS_FOUND`; documented in `docs/eval_results.md`.
- **Sandbox Isolation:** Verified `NetworkMode: none` and non-root execution (`uid 1000`) on all file analysis containers.
- **False Positive Control:** The Rule Validator requires each learned rule to match the missed sample and produce `FP = 0` across clean benchmark files (`testdata/clean/`) before it can be activated.
- **Test Suite:** CI runs `pytest` (contract, API, and sandbox integration tests) and builds/smoke-tests both Docker images; see `.github/workflows/ci.yml`.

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

| Role / Contribution | Member |
|---|---|
| Team lead · backend, sandbox analyzers, orchestrator, Red Team & Rule Agent, deployment | Muhammad Tauqir (`Muhammad-Tauqir`) |
| Frontend & Urdu RTL, mobile QA, submission description, demo planning | Alishba Shahwaiz |
| Red Agent — LLM test planner inside the technique allowlist | Hadiqa Jalal |
| Documentation, README and submission writing | Aqsa Saeed (`aqsasaeed1082`) |
| QA, testing and demo support | Hashir Siddiqi |
| System testing, QA and demo support | Muhammad Kashif |

---

## Notes for Contributors

- Never commit `.env` or any API key.
- Windows Defender will quarantine EICAR test files and macro samples. Exclude your local `testdata/` folder from scanning, and build the EICAR string at runtime instead of writing it out in one piece in source files.
- **Integration contract:** `app/models.py` and the samples in `docs/contracts/` (`specs.md` 6.5). Code against the samples; tell the team before changing them.
