# SafeGate AI

An agentic security gateway for files, links and messages. Forward anything suspicious and get an explained verdict in Urdu or English, plus a cleaned copy of the file.

> Pak Angels GenAI & Agentic AI Training, Cohort 12 Mid-Term Hackathon (18–20 Dec 2026)

**Status:** scaffolding only. The build starts Fri 18 Dec 2026, 8:00 PM PKT.

## Documents

- [prd.md](prd.md): Product Requirements Document (goals, scope, budget, timeline)
- [specs.md](specs.md): full technical specification (the source of truth for the build)

## Repository layout

```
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

## Setup

**Production (one VM, specs.md 11):** Caddy (HTTPS) → app (port 8000, never published) → sandbox containers.

```bash
cp .env.example .env                             # fill in the keys, DOMAIN and DOCKER_GID
sudo install -d -o 1000 -g 1000 -m 750 /data     # once: jobs + SQLite database
docker build -t safegate-sandbox:latest ./sandbox
docker compose up -d --build                     # then open https://$DOMAIN/health
```

`/data` is the same path on the host and in the app container, because the app starts
sandboxes through the host's Docker socket and the host resolves the `-v /data/jobs/<id>`
mount. Giving the app that socket is a known trade-off (specs.md 11): it is root on the host.
Caddy keeps its certificates in the `caddy_data` volume; don't delete it, or rebuilds can
hit Let's Encrypt rate limits.

**Local development (no Docker):**

```bash
python -m venv .venv
.venv/Scripts/activate        # Windows; on Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload # http://localhost:8000/health and /docs
pytest                        # contract + API tests
```

**Sandbox image** (analyzes files with no network, as uid 1000):

```bash
docker build -t safegate-sandbox:latest ./sandbox
pytest tests/test_sandbox_image.py -v   # skipped until the image exists
```

**Rate limit:** 10 scans/min per client IP (`RATE_LIMIT_PER_MIN`). Behind Caddy the
app must run with `FORWARDED_ALLOW_IPS=*` (in `.env.example`) so uvicorn takes the
real IP from X-Forwarded-For; otherwise every phone shares Caddy's IP and one limit.
Keep port 8000 unpublished so only Caddy can set that header.

**Integration contract:** `app/models.py` and the samples in `docs/contracts/`
(specs.md 6.5). Code against the samples; tell the team before changing them.

## Team

| Role | Member |
|---|---|
| R1 Team Leader + Backend | TBD |
| R2 Scanning + Disarm | TBD |
| R3 AI Agents | TBD |
| R4 Frontend + WhatsApp | TBD |
| R5 Docs + Presentation | TBD |
| R6 Testing + Links | TBD |

## Notes for contributors

- Never commit `.env` or any API key.
- Windows Defender will quarantine EICAR test files and macro samples. Exclude your local `testdata/` folder from scanning, and build the EICAR string at runtime instead of writing it out in one piece in source files.
 local `testdata/` folder from scanning, and build the EICAR string at runtime instead of writing it out in one piece in source files.
