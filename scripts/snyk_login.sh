#!/usr/bin/env bash
# One-time Snyk login for the optional `snyk` tool arm (Snyk Code). Same pattern as scripts/cursor_login.sh:
# `snyk auth` runs inside the arm's image with HOME pointing at a folder outside the repo.
# It prints a URL: open it in your browser, sign in to YOUR Snyk account and approve. Nothing from the stored
# login is printed. --auth-type=token: the CLI polls Snyk for the result (no localhost callback, which a
# container cannot receive) and stores a token in <home>/.config/configstore/snyk.json.
# Note: Snyk Code uploads the analysed code to Snyk, and Snyk's ToS prohibit benchmarking (see DESIGN.md).
set -eu
HOME_DIR="${1:-$HOME/.config/security-audit-arena/snyk-home}"
mkdir -p "$HOME_DIR"; chmod 700 "$HOME_DIR"
cd "$(dirname "$0")/.."
IMAGE=arena-tool-snyk:1.1305.2
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q -t "$IMAGE" -f docker/Dockerfile.tool-snyk docker
docker run --rm -it --network bridge --user "$(id -u):$(id -g)" \
  -e HOME=/home/agent -e SNYK_DISABLE_ANALYTICS=1 -v "$HOME_DIR:/home/agent" \
  "$IMAGE" snyk auth --auth-type=token
docker run --rm --network bridge --user "$(id -u):$(id -g)" \
  -e HOME=/home/agent -e SNYK_DISABLE_ANALYTICS=1 -v "$HOME_DIR:/home/agent" \
  "$IMAGE" snyk whoami --experimental
