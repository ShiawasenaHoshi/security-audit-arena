#!/usr/bin/env bash
# Run queue, one cell at a time. After each: stage1, results/*.md, commit and push of results/ only.
# Finished cells (manifest with status ok) are skipped, so the script can be restarted.
# Stops after 3 failed cells in a row (usually the subscription limit is exhausted).
set -u
cd "$(dirname "$0")/.."
SMALL=${SMALL:-small-20261204}
POOL=${POOL:-pool-20261204}
START_AT=${START_AT:-}          # "YYYY-MM-DD HH:MM:SS" UTC: wait until this time
ARMS="control mantis-lite cloudflare-quick"
SMALL_TARGETS="tastyigniter-payregister filegator pgedge-rag"
POOL_TARGETS="atomic-server oauthlib djangocms-versioning djangocms-moderation fof-oauth domshell rembg"
fails=0

if [ -n "$START_AT" ]; then
  T=$(date -j -u -f "%Y-%m-%d %H:%M:%S" "$START_AT" +%s)
  while [ "$(date -u +%s)" -lt "$T" ]; do sleep 60; done
fi

status_of() {  # run target arm rep -> status or empty
  local m="runs/$1/$2/claude/$3/r$4/manifest.json"
  [ -f "$m" ] && python3 -c "import json;print(json.load(open('$m'))['status'])" 2>/dev/null
}

publish() {
  uv run arena summary --runs "$SMALL" --out "results/$SMALL.md" \
    --title "Small 2026-12-04: tastyigniter-payregister, filegator, pgedge-rag × 3 arms × N repeats" >/dev/null
  if [ -d "runs/$POOL" ]; then
    uv run arena summary --runs "$POOL" --out "results/$POOL.md" \
      --title "Pool 2026-12-04: remaining targets × 3 arms" >/dev/null
  fi
  git add results/ >/dev/null 2>&1
  git commit -q -m "results: $1

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>" -- results/ >/dev/null 2>&1 && git push -q origin main >/dev/null 2>&1
  echo "[pushed] $1"
}

cell() {  # run target arm rep
  local st; st=$(status_of "$1" "$2" "$3" "$4")
  if [ "$st" = "ok" ]; then echo "[skip] $2/$3/r$4"; return; fi
  echo "[cell] $(date -u +%H:%M:%S) $2/$3/r$4"
  uv run arena run --targets "$2" --arms "$3" --repeats 1 --rep-from "$4" --run-id "$1" 2>&1 \
    | grep -E "^\[(start|done|deps|docker)\]|Error|Traceback"
  st=$(status_of "$1" "$2" "$3" "$4")
  if [ "$st" = "ok" ]; then fails=0; else fails=$((fails + 1)); fi
  publish "$2 $3 r$4 ($st)"
  if [ "$fails" -ge 3 ]; then echo "[stop] 3 failed cells in a row: the limit is probably exhausted"; exit 2; fi
}

for rep in 1 2 3; do
  for t in $SMALL_TARGETS; do for a in $ARMS; do cell "$SMALL" "$t" "$a" "$rep"; done; done
done
for rep in 1 2; do
  for t in $POOL_TARGETS; do for a in $ARMS; do cell "$POOL" "$t" "$a" "$rep"; done; done
done
echo "[queue done] $(date -u)"
