# syntax=docker/dockerfile:1
# SafeGate app: FastAPI behind Caddy (specs.md 3, 11). Builds on amd64 and arm64.
#   docker compose up -d --build
# The sandbox has its own image (sandbox/Dockerfile); this one never parses uploads.

# Docker CLI only (no daemon): the orchestrator starts sandbox containers through the
# host's Docker socket, mounted by docker-compose.yml.
FROM docker:29-cli AS dockercli

FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker

COPY requirements.txt /tmp/requirements.txt
RUN pip install --prefer-binary -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt

# uid 1000, the same as the sandbox user: job folders the app creates are already
# writable by the sandbox, so intake needs no chown or chmod 777 (app/intake.py).
RUN groupadd --gid 1000 safegate \
 && useradd --uid 1000 --gid 1000 --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin safegate

# Code is root-owned and read-only for the app user. .env is not copied (.dockerignore):
# secrets come in at run time from env_file.
WORKDIR /app
COPY app/ /app/app/
COPY scripts/ /app/scripts/
# Trusted clean fixtures for Rule Agent validation (#32).
COPY testdata/clean/ /app/testdata/clean/
# Hand-made macro template for the Red Team generators (#29).
COPY testdata/risky/templates/ /app/testdata/risky/templates/
# Base YARA rules listed by GET /api/rules (#58).
COPY sandbox/rules/base/ /app/sandbox/rules/base/
RUN chmod -R a+rX,go-w /app

USER 1000:1000
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status == 200 else 1)"]

# --proxy-headers + FORWARDED_ALLOW_IPS (from .env): take the client IP from Caddy's
# X-Forwarded-For, so the rate limit is per phone, not per Caddy (app/ratelimit.py).
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
