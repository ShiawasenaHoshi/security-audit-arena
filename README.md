# security-audit-arena

A reproducible test bench for comparing AI security-audit methodologies (skills, plugins, tools) against each other and against a **control**: the same model with a plain "find vulnerabilities" prompt and no methodology.

The question it answers: does a methodology such as Google's Mantis skills or Cloudflare's security-audit-skill find more real vulnerabilities than the bare model, and at what cost?

Status: early. Two runners (`claude`, `cursor-grok`), three arms, stage-1 scoring. Design: [DESIGN.md](DESIGN.md). Target pool: [targets.yaml](targets.yaml).

## How it works

- **Targets** are public projects at the commit *before* a security fix that was published after the model's training cutoff, so the model cannot know the answer. Ground truth is the set of known vulnerabilities: GitHub advisories (GHSA), repo-only advisories and silent security fixes.
- **Arms** are the compared variants. All arms in a cell use the same model, the same effort, the same inputs (no repo name, no commit) and the same budget. The only difference is the methodology.
- **Isolation**: every run gets its own Docker container. The target is mounted read-only, the agent has Bash and may execute target code inside the container, and the only way out is an egress proxy that allows the model API only. The real token never enters the container: the agent holds a dummy token and the proxy swaps it.
- **Runners**: `claude` (Claude Code) and `cursor-grok` (Cursor CLI with Grok 4.7). Both use a subscription login, no API keys. For `cursor-grok` the proxy cannot swap credentials, so a per-run copy of the Cursor login is inside the container and the proxy tunnels only Cursor's hosts.
- **Accounting** uses `modelUsage` and `total_cost_usd` from Claude Code's result event, which include subagents. (The `usage` field does not.)
- **Scoring, stage 1**: a finding matches a known vulnerability if it hits the same file and overlaps the fix's lines ±15, or names the same function.

## First results (preliminary)

Three targets, Claude Code with `claude-opus-5-5`, one run per cell. This is a harness check, not a verdict: one run per cell is noise.

Share of known vulnerabilities found:

| Target (known vulns) | control | mantis-lite | cloudflare-quick |
|---|---|---|---|
| tastyigniter-payregister (4) | 0.75 | 0.75 | 0.75 |
| filegator (6) | 0.67 | 0.50 | 0.83 |
| pgedge-rag (3) | 1.00 | 0.67 | 1.00 |
| **Cost per run** (API list price) | ~$1 | ~$3.3 | ~$18.6 |
| **Time per run** | 1–4 min | 5–10 min | 18–27 min |

So far the control is close to the best arm at about 1/18 of the cost. A first Cursor run with Grok 4.7 High (tastyigniter only so far) found all 4 known issues in every arm, including the Square 100x overcharge that no Claude arm reported. Details: [results/](results/).

## Running

```bash
uv sync
# claude auth: a token from `claude setup-token`,
#   in CLAUDE_CODE_OAUTH_TOKEN or in ~/.config/security-audit-arena/claude-oauth-token (chmod 600)
uv run arena run --targets smoke --runners claude --arms control,cloudflare-quick,mantis-lite --repeats 1
uv run arena score   --run <run-id>
uv run arena summary --runs <run-id> --out results/<run-id>.md
```

- `--targets`: an id, a comma-separated list, or a preset from `targets.yaml` (`smoke`, `small`, `all`).
- `--fresh-after YYYY-MM-DD`: freshness threshold; defaults to the runner's cutoff (`runners/<name>.yaml`).
- `--parallel N`, `--model`, `--max-budget-usd`, `--timeout-s`: overrides for debugging.
- Rerunning with the same `--run-id` skips cells that already finished `ok` (`--redo` to rerun them). If a runner reports a subscription/usage limit, the cell gets status `quota` and that runner's remaining cells are skipped.
- `--isolation docker|host`: `docker` by default; `host` means no shell, read-only.
- Dry run of the harness: `--arms probe-docker --model claude-haiku-5-5 --max-budget-usd 0.5` (or `--arms probe --isolation host`).

Cursor login (once): `scripts/cursor_login.sh`, then open the printed URL. The login is stored in `~/.config/security-audit-arena/cursor-home`, outside the repo.

Requires Docker. Images `arena-base`, `arena-php`, `arena-go` are built from `docker/` on first use; the egress proxy is `mitmproxy/mitmproxy:12.3.1`.

## Layout

- `arena/fetch.py`: target snapshot at `vuln_commit` (GitHub tarball, without `.git`, `CHANGELOG*`, `SECURITY.md`, links) into `snapshots/`; skills at a pinned commit into `vendor/`; fix line ranges for scoring.
- `arena/runner_claude.py`: `claude -p --output-format stream-json --verbose`, empty `CLAUDE_CONFIG_DIR` and `HOME` per run, `--setting-sources user`, skills installed into `CLAUDE_CONFIG_DIR/skills`, loading verified via the `system/init` event.
- `arena/docker_env.py`: per-run container (read-only rootfs, `--cap-drop ALL`, default seccomp, non-root), a per-run `--internal` network, and the egress proxy (`docker/inject_auth.py`). Target dependencies are installed ahead of time with scripts disabled.
- Host mode: no Bash/WebFetch/WebSearch/MCP; reads limited to the snapshot, the output folder and the skills; writes only to the output folder.
- `arms/*.yaml`: prompt, skills, normalizer. `arena/normalize.py` converts Cloudflare (`report-schema.json`) and Mantis (`workspace/findings/*.json`) reports to the common schema deterministically.
- `arena/score.py`: stage 1. `arena/summary.py`: results tables. `arena/silent.py`: candidate silent fixes via the GitHub API.

Run output: `runs/<run-id>/<target>/<runner>/<arm>/r<k>/` with `transcript.jsonl`, `findings.json`, `usage.json`, `manifest.json`, `score_stage1.json`, `raw/`. `runs/` is not committed.

## Disclosure policy

If an arm reports something that matches no advisory and no silent fix, it may be an undisclosed vulnerability. Raw findings and transcripts for that target are not published, and summaries show only a count, until the maintainers have been notified.

## Limitations

- `cursor-grok`: the Cursor login is inside the container (egress limited to Cursor's hosts); cursor-agent reports tokens but no cost; skill loading is checked by use in the transcript, not by an init event; account-level Cursor user rules still apply.
- Tooling images exist only for PHP and Go; Rust and Python targets need their own images.
- Code running in the container can spend subscription quota through the proxy (the dummy token works for the API), but cannot exfiltrate the token or send data with a foreign key.
- No disk quota on `/work/out` and `/work/scratch`.
- Stage 1 has no LLM matcher and no CWE-family check; ±15 lines still gives false matches in nearby code.

## License

[MIT](LICENSE)
