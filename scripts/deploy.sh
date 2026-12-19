#!/bin/sh
# Deploy the latest main on the VM: pull, rebuild, restart, check /health.
#
# Run by GitHub Actions (.github/workflows/deploy.yml) over SSH. The deploy key in
# ~/.ssh/authorized_keys is locked to this script, so it can do nothing else:
#   command="/usr/local/bin/safegate-deploy",restrict ssh-ed25519 AAAA... github-deploy
# Installed as a root-owned copy, so a change to this file in the repo only takes effect
# once someone with shell access installs it again:
#   sudo install -m 755 -o root -g root scripts/deploy.sh /usr/local/bin/safegate-deploy
#
# .env and /data are never touched: .env is git-ignored, /data is outside the repo.
set -eu

REPO="${SAFEGATE_REPO:-/home/ubuntu/safegate-ai}"
BRANCH=main

# One deploy at a time; a second one waits for the first.
exec 9>/tmp/safegate-deploy.lock
flock 9

cd "$REPO"
# DOMAIN only, read as text: .env is never run as shell code.
DOMAIN=$(sed -n 's/^DOMAIN=\([A-Za-z0-9.-]*\)[[:space:]]*$/\1/p' .env 2>/dev/null | tail -1)

echo "deploy: fetching $BRANCH"
git fetch -q origin "$BRANCH"
git checkout -q "$BRANCH"
# The VM copy is never edited by hand: make it exactly origin/main.
git reset -q --hard "origin/$BRANCH"
echo "deploy: at $(git log --oneline -1)"

echo "deploy: building sandbox image"
docker build -q -t safegate-sandbox:latest ./sandbox >/dev/null

echo "deploy: starting containers"
docker compose up -d --build --remove-orphans --quiet-pull 2>&1 | tail -3

# Wait for the app's own healthcheck, then check the public URL end to end.
for i in $(seq 1 30); do
  status=$(docker inspect --format '{{.State.Health.Status}}' "$(docker compose ps -q app)" 2>/dev/null || echo unknown)
  [ "$status" = healthy ] && break
  sleep 2
done
[ "$status" = healthy ] || { echo "deploy: app is $status"; docker compose logs --tail 30 app; exit 1; }

if [ -n "${DOMAIN:-}" ]; then
  curl -fsS --max-time 10 "https://$DOMAIN/health" >/dev/null || { echo "deploy: https://$DOMAIN/health failed"; exit 1; }
fi

docker image prune -f >/dev/null 2>&1 || true
echo "deploy: OK, https://${DOMAIN:-?}/health is healthy"
