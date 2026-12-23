#!/usr/bin/env bash

set -e

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

if ! command -v docker >/dev/null 2>&1; then
  zenity --error --text="Docker is not installed or not available in PATH." 2>/dev/null || \
    printf 'Docker is not installed or not available in PATH.\n' >&2
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  zenity --error --text="Docker Compose v2 is required (try: docker compose version)." 2>/dev/null || \
    printf 'Docker Compose v2 is required (try: docker compose version).\n' >&2
  exit 1
fi

docker compose up --build -d

URL="http://localhost:8080"
if command -v xdg-open >/dev/null 2>&1; then
  xdg-open "$URL" >/dev/null 2>&1 &
else
  printf 'PixelCipher is running at %s\n' "$URL"
fi
