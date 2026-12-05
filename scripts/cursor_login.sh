#!/usr/bin/env bash
# One-time Cursor subscription login for the cursor runners.
# Runs `cursor-agent login` inside the arena base image, with HOME pointing at a folder outside the repo.
# It prints a URL: open it in your browser and sign in. Nothing is printed from the stored login.
set -eu
HOME_DIR="${1:-$HOME/.config/security-audit-arena/cursor-home}"
mkdir -p "$HOME_DIR"; chmod 700 "$HOME_DIR"
cd "$(dirname "$0")/.."
docker image inspect arena-base:latest >/dev/null 2>&1 || docker build -q -t arena-base:latest -f docker/Dockerfile.base docker
docker run --rm -it --network bridge --user "$(id -u):$(id -g)" \
  -e HOME=/home/agent -e NO_OPEN_BROWSER=1 -v "$HOME_DIR:/home/agent" \
  arena-base:latest cursor-agent login
docker run --rm --network bridge --user "$(id -u):$(id -g)" \
  -e HOME=/home/agent -v "$HOME_DIR:/home/agent" arena-base:latest cursor-agent status
