#!/bin/sh
# Starts or updates Sentowl on a server. Safe to run again.
set -eu
cd "$(dirname "$0")"
command -v docker >/dev/null 2>&1 || { echo "Install Docker first: https://docs.docker.com/engine/install/"; exit 1; }
[ -f .env ] || python3 make_env.py
docker compose --env-file .env up -d --build
echo "Waiting for Sentowl to start..."
i=0
until [ "$(docker compose --env-file .env ps app --format '{{.Health}}')" = "healthy" ]; do
  i=$((i + 1))
  if [ "$i" -gt 40 ]; then echo "It didn't start. Here's why:"; docker compose --env-file .env logs --tail 20 app; exit 1; fi
  sleep 3
done
echo "Sentowl is running at $(grep '^PUBLIC_URL' .env | cut -d"'" -f2)"
