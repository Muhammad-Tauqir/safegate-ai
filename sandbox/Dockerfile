# syntax=docker/dockerfile:1
# SafeGate sandbox: analyzes one untrusted file with no network (specs.md 3, 8.2; issue #16).
# Builds on amd64 and arm64 (Oracle Ampere):
#   docker build -t safegate-sandbox:latest ./sandbox
#   docker buildx build --platform linux/arm64 -t safegate-sandbox:arm64 ./sandbox
# The orchestrator runs it with --network none --read-only --user 1000:1000 (specs.md 3).

FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# libmagic1: real file type from content (python-magic)
# tesseract-ocr-urd: OCR for WhatsApp screenshots, English + Urdu (issue #40)
# poppler-utils: pdftoppm for PDF flatten to images (issue #25)
RUN apt-get update \
 && apt-get install -y --no-install-recommends libmagic1 \
      tesseract-ocr tesseract-ocr-eng tesseract-ocr-urd poppler-utils \
 && rm -rf /var/lib/apt/lists/*

# No compiler in the image: every package has prebuilt wheels for amd64 and arm64.
# --prefer-binary keeps pip on those wheels; a package that would need compiling fails here.
COPY requirements.txt /tmp/requirements.txt
RUN pip install --prefer-binary -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt

# Unprivileged user; uid 1000 matches the job folder owner set by app/intake.py
RUN groupadd --gid 1000 sandbox \
 && useradd --uid 1000 --gid 1000 --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin sandbox

# Code and rules are owned by root and read-only for the sandbox user. No secrets are
# copied: the build context is this folder only, and nothing here reads env keys.
WORKDIR /app
COPY analyze.py disarm.py ocr.py /app/
COPY analyzers/ /app/analyzers/
COPY rules/ /app/rules/
RUN python -m compileall -q /app \
 && chmod -R a+rX,go-w /app

USER 1000:1000
CMD ["python", "-I", "/app/analyze.py", "/job/input", "/job/evidence.json"]
