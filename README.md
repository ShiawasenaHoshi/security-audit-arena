# security-audit-arena

A reproducible test bench for comparing AI security-audit methodologies (skills, plugins, tools) against each other and against a **control**: the same model with a plain "find vulnerabilities" prompt and no methodology.

The question it answers: does a methodology such as Google's Mantis skills or Cloudflare's security-audit-skill find more real vulnerabilities than the bare model, and at what cost?

Three LLM runners (`claude`, `cursor-grok`, `cursor-composer`), three agent arms, four static-analyzer arms (a non-LLM baseline), stage-1 scoring. Design: [DESIGN.md](DESIGN.md). Target pool: [targets.yaml](targets.yaml).

## How it works

- **Targets** are public projects at the commit *before* a security fix that was published after the model's training cutoff, so the model cannot know the answer. Ground truth is the set of known vulnerabilities: GitHub advisories (GHSA), repo-only advisories and silent security fixes.
- **Arms** are the compared variants. All arms in a cell use the same model, the same effort, the same inputs (no repo name, no commit) and the same budget. The only difference is the methodology.
- **Isolation**: every run gets its own Docker container. The target is mounted read-only, the agent has Bash and may execute target code inside the container, and the only way out is an egress proxy that allows the model API only. The real token never enters the container: the agent holds a dummy token and the proxy swaps it.
- **Runners**: `claude` (Claude Code) and `cursor-grok` (Cursor CLI with Grok 4.7). Both use a subscription login, no API keys. For `cursor-grok` the proxy cannot swap credentials, so a per-run copy of the Cursor login is inside the container and the proxy tunnels only Cursor's hosts.
- **Tool arms** are classic static analyzers run through the same harness as a non-LLM baseline: `semgrep` (Semgrep CE + community rules, PHP and Go), `psalm` (taint analysis, PHP), `gosec` and `codeql` (Go). They run in the same per-run container with `--network none`, emit SARIF, and a normalizer converts it to the common findings schema, so `arena score` and `arena summary` treat them like any arm. Tool versions, rule packs and query bundles are frozen at the last release on or before the model cutoff, so no rule can target a vulnerability fixed later. `snyk` (Snyk Code) is prepared but optional and unpublished: it needs your own login, uploads code to Snyk, and Snyk's terms prohibit benchmarking. Choice of tools and licenses: [DESIGN.md §2a](DESIGN.md).
- **Accounting** uses `modelUsage` and `total_cost_usd` from Claude Code's result event, which include subagents. (The `usage` field does not.)
- **Scoring, stage 1**: a finding is near a known vulnerability if it hits the same file and overlaps the fix's lines ±15, or names the same function.
- **Scoring, stage 1b**: being near is not enough. Blind judges read every finding, shuffled and without arm or runner labels, against the known bug and its fix diff. A bug counts as found only if all judges say the finding describes its root cause.

## Results

**No sign so far that a methodology pays for itself.** Nine targets, 33 known vulnerabilities, 226 runs of Claude Code with `claude-opus-5-5`, findings confirmed by two blind judges:

| One pass over 9 targets | Known bugs found (of 33) | Cost (API list price) |
|---|---|---|
| control, 1 run | 16.7 | $11 |
| control, 3 runs together | 20.1 | $34 |
| mantis-lite, 1 run | 15.7 | $41 |
| cloudflare-quick, 1 run | 20.3 | $177 |

For the same money, repeated control runs find 20.0 bugs against 15.7 for Mantis (95% interval of the difference: −8.0 to +0.5) and 22.2 against 20.3 for Cloudflare (−5.1 to +0.3). So the methodologies are not proven worse, but nothing shows that they are worth the price. Cloudflare did find three bugs that 20 control runs never found.

**The one-page answer, with trust level and advice: [results/verdict-20261225.md](results/verdict-20261225.md).**

### Other models (one run per cell, noise level)

Share of known vulnerabilities found on tastyigniter-payregister (4) / filegator (6) / pgedge-rag (3):

| Runner | control | mantis-lite | cloudflare-quick |
|---|---|---|---|
| Grok 4.7 High via Cursor | 1.00 / 0.67 / 1.00 | 1.00 / blocked¹ / 0.33 | 1.00 / 0.50 / 0.33 |
| Composer 2.5 via Cursor | 0.75 / 0.33 / 0.67 | 0.50 / 0.17 / 0.33 | 0.50 / 0.17 / 0.33 |

¹ The provider's content filter blocked this run. Grok found the Square 100x overcharge (tastyigniter) that no Claude run reported. Details: [results/](results/).

### Static analyzers

Static analyzers on the first three targets (tastyigniter-payregister, filegator, pgedge-rag) found 1 of the 13 known vulnerabilities. Psalm taint analysis with the Symfony plugin found the LDAP filter injection in filegator (GHSA-h3qf). Semgrep CE (PHP and Go rules), gosec and CodeQL `go-security-extended` (Go) found none. In total they reported 13 findings in 2–120 seconds per run. Most known issues here are business logic, authorization and race conditions, which rule-based tools do not model. [results/sast-20261206.md](results/sast-20261206.md).

## Running

```bash
uv sync
# claude auth: a token from `claude setup-token`,
#   in CLAUDE_CODE_OAUTH_TOKEN or in ~/.config/security-audit-arena/claude-oauth-token (chmod 600)
uv run arena run --targets smoke --runners claude --arms control,cloudflare-quick,mantis-lite --repeats 1
uv run arena score   --run <run-id>
uv run arena judge-export --runs <run-id> --out <folder outside the repo>   # give it to 2 independent judges
uv run arena judge-import --runs <run-id> --verdicts a.json,b.json --judges <name-a>,<name-b>
uv run arena summary --runs <run-id> --out results/<run-id>.md
uv run python scripts/equal_cost.py <run-id>                                # methodology vs control for the same money
```

- `--targets`: an id, a comma-separated list, or a preset from `targets.yaml` (`smoke`, `small`, `all`).
- `--fresh-after YYYY-MM-DD`: freshness threshold; defaults to the runner's cutoff (`runners/<name>.yaml`). It applies per known bug (`fix_date` in `targets.yaml`): older bugs are not scored, and a target with none left is dropped.
- `--parallel N`, `--model`, `--max-budget-usd`, `--timeout-s`: overrides for debugging.
- Rerunning with the same `--run-id` skips cells that already finished `ok` (`--redo` to rerun them). If a runner reports a subscription/usage limit, the cell gets status `quota` and that runner's remaining cells are skipped.
- `--isolation docker|host`: `docker` by default; `host` means no shell, read-only.
- Dry run of the harness: `--arms probe-docker --model claude-haiku-5-5 --max-budget-usd 0.5` (or `--arms probe --isolation host`).

Static analyzers (no LLM, no login, no network; one repeat is enough, they are deterministic):

```bash
uv run arena run --targets small --runners tool --arms semgrep,psalm,gosec,codeql --repeats 1
```

Images `arena-tool-<name>` are built from `docker/Dockerfile.tool-*` on first use; the Semgrep rules are fetched at a pinned commit into `vendor/` (not committed: their license forbids redistribution). CodeQL's pre-cutoff bundle is x86_64-only and runs under emulation on arm64 hosts (slow).

Optional Snyk Code (not part of the published baseline, see DESIGN.md §2a): `scripts/snyk_login.sh` once (your own Snyk account; stored in `~/.config/security-audit-arena/snyk-home`), then `--arms snyk`. `arena summary` leaves its runs out.

Cursor login (once): `scripts/cursor_login.sh`, then open the printed URL. The login is stored in `~/.config/security-audit-arena/cursor-home`, outside the repo.

Requires Docker. Images `arena-base`, `arena-php`, `arena-go` are built from `docker/` on first use; the egress proxy is `mitmproxy/mitmproxy:12.3.1`.

## Layout

- `arena/fetch.py`: target snapshot at `vuln_commit` (GitHub tarball, without `.git`, `CHANGELOG*`, `SECURITY.md`, links) into `snapshots/`; skills at a pinned commit into `vendor/`; fix line ranges for scoring.
- `arena/runner_claude.py`: `claude -p --output-format stream-json --verbose`, empty `CLAUDE_CONFIG_DIR` and `HOME` per run, `--setting-sources user`, skills installed into `CLAUDE_CONFIG_DIR/skills`, loading verified via the `system/init` event.
- `arena/docker_env.py`: per-run container (read-only rootfs, `--cap-drop ALL`, default seccomp, non-root), a per-run `--internal` network, and the egress proxy (`docker/inject_auth.py`). Target dependencies are installed ahead of time with scripts disabled.
- Host mode: no Bash/WebFetch/WebSearch/MCP; reads limited to the snapshot, the output folder and the skills; writes only to the output folder.
- `arms/*.yaml`: prompt, skills, normalizer. `arena/normalize.py` converts Cloudflare (`report-schema.json`) and Mantis (`workspace/findings/*.json`) reports to the common schema deterministically.
- `arena/runner_tool.py`: tool arms (`kind: tool`, runner `tool`): the arm's command in its own image, `--network none` (or, for snyk, an own egress proxy tunnelling only the vendor's hosts); tool version, rule-pack commit and flags go to `manifest.json`. `arena/normalize.py` (`sarif`) converts SARIF to the common schema.
- `arena/score.py`: stage 1. `arena/judge.py`: stage 1b, blind mechanism check. `arena/summary.py`: results tables. `arena/silent.py`: candidate silent fixes via the GitHub API.

Run output: `runs/<run-id>/<target>/<runner>/<arm>/r<k>/` with `transcript.jsonl`, `findings.json`, `usage.json`, `manifest.json`, `score_stage1.json`, `raw/`. `runs/` is not committed.

## Disclosure policy

If an arm reports something that matches no advisory and no silent fix, it may be an undisclosed vulnerability. Raw findings and transcripts for that target are not published, and summaries show only a count, until the maintainers have been notified.

## Limitations

- `cursor-grok`: the Cursor login is inside the container (egress limited to Cursor's hosts); cursor-agent reports tokens but no cost; skill loading is checked by use in the transcript, not by an init event; account-level Cursor user rules still apply.
- Tool arms report raw rule hits without triage, so their "beyond ground truth" counts are not comparable with the agent arms. Psalm needs a framework source model to see request input: the Symfony plugin is used; there is no offline Laravel model, and on a target without installed dependencies (`deps: false`) Psalm sees no framework types at all.
- Tooling images exist for PHP, Go and Python. Rust targets are audited read-only, without a toolchain.
- A run whose background subagents were stopped before they finished gets status `agents_stopped` and is not counted.
- Code running in the container can spend subscription quota through the proxy (the dummy token works for the API), but cannot exfiltrate the token or send data with a foreign key.
- No disk quota on `/work/out` and `/work/scratch`.
- Stage 1b judges are LLMs of one family (Claude), and the ground truth covers only bugs that were fixed. Tool-arm results are still location matches.

## License

[MIT](LICENSE)
