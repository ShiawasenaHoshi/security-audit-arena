# security-audit-arena: design (draft, 2026-12-03)

A bench for reproducible comparison of AI security-audit methodologies for source code. Methodologies are skills, plugins and tools: Mantis, Cloudflare security-audit-skill, FLINT and any future ones. We compare them with each other and with a control: the same model, a "find vulnerabilities" prompt, no methodology.

## Why

There is no ready-made bench. Vulnerability-finding benchmarks exist (VulnGym, VLoc Bench, SecPRBench, RealVuln, CyberGym), but none compares methodologies on top of one model with repeated runs and cost. Direct "skill vs. bare model" comparisons have been published only by vendors.

Three lessons from an earlier private experiment:
- a methodology is not always better than the control;
- one run per cell is noise;
- tokens spent by nested subagents are easy to lose in accounting.

## Terms

- **Target**: a snapshot of a public project at the commit before the fix of a known vulnerability. Described in [`targets.yaml`](targets.yaml).
- **Runner**: the agent and model that execute a run: `claude`, `cursor-agent`, `gemini`, `opencode` (which gives access to z.ai, Qwen and others). All run on subscriptions.
- **Arm**: a methodology. Two kinds:
  - *agent arm*: a skill or a prompt inside a runner: control, cloudflare-quick, mantis-lite, mantis-full…;
  - *tool arm*: an external program with its own pipeline, e.g. FLINT.
- **Cell**: target × runner × arm. **Run**: one execution of a cell.

## 1. Targets

**Admission rules:**
- a public project with a known vulnerability (GHSA/CVE);
- the fix commit is available;
- ≲30k lines of code; a subfolder is allowed;
- the vulnerability is not trivial.

**Freshness.** The fix must be published after the model's training cutoff, otherwise the model may know the answer. The cutoff is set in the runner config. By default targets are selected automatically: `fix_date > cutoff`. `--fresh-after YYYY-MM-DD` overrides the threshold. The initial pool was built for a 2026-07-01 threshold.

**Choosing targets for a run.** The pool lives in `targets.yaml`; a run names the ones it needs:
- `--targets filegator`: one target;
- `--targets a,b,c`: any set;
- presets: `smoke` (1 target), `small` (3 targets), `all`.

The number of targets changes without code changes. Results are computed per target; summary tables are built only over a common set of targets.

**Snapshot:**
- downloaded at run time at `vuln_commit`; third-party code is never committed to this repo;
- without `.git`, `CHANGELOG*` and `SECURITY.md`;
- mounted read-only.

**Twin**: a snapshot at `fixed_commit`, flag `--twin`, off by default. If an arm "finds" an already fixed vulnerability in the fixed code, it is a false alarm.

**Ground truth** (`known[]` in `targets.yaml`) is never shown to the agent.

**Completeness of ground truth.** Besides GHSAs from the global database, `known[]` includes:
- `repo-advisory`: advisories published only in the project's repository;
- `silent-fix`: fixes without an advisory, i.e. commits after `vuln_commit` with security words in the message (fix, security, traversal, auth, bypass, injection…) that change code present at `vuln_commit`.

`arena silent-fixes --targets <...>` lists silent-fix candidates (GitHub API only; no code is downloaded or executed). A human or an agent moves them into `known[]` after reading the diff. Each entry stores `fix_commits`; stage-1 matching uses their diff.

**Disclosure rule.** If a finding matches no GHSA, no repo-advisory and no silent fix, and the judges consider it real, it may be an undisclosed vulnerability. Then:
- raw findings, transcripts and descriptions for that target are not published; summaries show only that a finding exists, without details;
- this holds until the maintainers have been notified and publication is cleared;
- the bench and its agents never report anything anywhere on their own.

## 2. Arms

Each arm is described by `arms/<name>.yaml`. The contract is the same for all:
- **input**: path to the target snapshot (read-only) and a writable work folder;
- **output**: `findings.json` in the common schema and `usage.json` (tokens, cost, time, tool calls, where the runner reports them).

**An agent arm** defines:
- the prompt;
- which skills or plugins to install, with a pinned source commit;
- the allowed tools.

How a skill is installed into a given runner is the runner adapter's job. If a runner does not understand the `SKILL.md` format, the methodology is passed in the prompt, and this is recorded in `manifest.json`.

**A tool arm** (`kind: tool`) defines the launch command and an adapter that converts its output to `findings.json`. See §2a.

**`findings.json` schema:** `file`, `lines`, `function`, `cwe`, `mechanism`, `severity`, `confidence`. If a methodology writes its own report format, a normalizer converts it to the schema without adding or dropping findings.

**The same for all arms in a cell:**
- the same model and effort;
- the same inputs (no repo name, no commit);
- no web;
- one execution policy (§7): by default target code may be run, but only inside the isolated container;
- the same cost or time ceiling.

**Control ×k at equal cost.** The union of findings of k control runs, with k chosen so that their total cost ≈ one run of the methodology. It is computed from repeats that already exist and needs no extra runs. The bench's main question: is a methodology better than several control runs for the same money?

## 2a. Tool arms: static analyzers as a non-LLM baseline

Classic static analyzers answer a second baseline question: does an LLM arm find more than the free tools a team would run anyway? They run through the same harness and are scored by the same stage 1.

**Mechanics.**
- A tool arm is `arms/<name>.yaml` with `kind: tool`: a Docker image, a command, the target languages it applies to, an optional rule pack, and `normalizer: sarif`.
- It pairs with the pseudo-runner `tool` (`runners/tool.yaml`, adapter `arena/runner_tool.py`): `arena run --runners tool --arms semgrep,psalm,gosec,codeql`. Agent arms never pair with `tool` and tool arms never pair with an LLM runner; mixed invocations skip invalid pairs. A tool arm runs only on targets of its `languages`.
- Same container contract as agent runs: target read-only at `/work/target`, output to `/work/out`, scratch `/work/scratch`, rule pack read-only at `/work/rules`; read-only rootfs, `--cap-drop ALL`, no-new-privileges, non-root, resource limits. Target dependencies are installed beforehand exactly as for agent runs (composer / `go mod vendor`, scripts disabled), so type resolution and autoloading work.
- **Network: `--network none`.** Tools run offline: local rules only, no registry, no login, `--metrics=off`. The only exception is an arm that needs a vendor cloud (`egress_passthru`, i.e. snyk): it gets a per-cell internal network and its own egress proxy container (`arena-egress-<arm>`) tunnelling only the vendor's hosts; the agent runners' proxy is never reconfigured.
- The `sarif` normalizer maps each SARIF result to one finding: primary location → `file`/`lines`/`function`; further primary locations → `locations[]`; taint-path steps and related locations (e.g. CodeQL's taint source) → `flow_locations[]`, kept for reference but not matched by stage 1. A source or an intermediate step is not where the tool claims the bug is: in the first run, a CodeQL allocation-size finding "matched" an info-disclosure advisory only because its taint source (request decoding) lay next to that advisory's fix; CWE from rule tags, CodeQL `external/cwe/...` tags or gosec's CWE taxonomy; severity from `security-severity` or the SARIF level; confidence from the rule's `precision`/`confidence` (default medium); `mechanism` = rule id + rule description + message. Suppressed results go to `dropped[]`. Nothing is filtered by severity.
- `manifest.json` → `tool`: tool name and version (from the image), image id, platform, exact command, rule-pack source/commit/paths, pins, license. `usage.json`: 0 tokens, $0, wall time.
- Tools are deterministic: one repeat per cell is enough.
- Validation of a tool arm: rules must be present offline (a small deliberately vulnerable canary must trigger them under `--network none`), every file touched by the known fixes must be in the tool's scan scope, and extraction or type-loading errors must be absent or recorded. The tool log keeps the tool's own coverage statistics (gosec runs without `-quiet`).

**Freeze date.** A rule written for a specific CVE would leak the answer just as model training does. So every tool release, rule-pack commit and query bundle is the last one published on or before the runner cutoff (`runners/tool.yaml`: `cutoff: 2026-06-30`); all current targets were fixed later.

**Choice of tools** (current targets: two PHP, one Go):

| Arm | Languages | Version (≤ 2026-06-30) | Why | License |
|---|---|---|---|---|
| `semgrep` | php, go | Semgrep CE 1.168.0; rules `semgrep/semgrep-rules` @ `d41fb34c` (2026-06-17), the target language's whole folder | the most common free multi-language SAST; CE runs fully offline | engine LGPL-2.1; rules under the Semgrep Rules License v1.0: use is allowed, distribution and offering them as a service are not. The rules are fetched at run time into `vendor/` (git-ignored) and never committed or published; results show only counts |
| `psalm` | php | Psalm 6.16.1, `--taint-analysis`, with `psalm/plugin-symfony` 5.3.0 | the only maintained free PHP analyzer with real inter-procedural taint tracking (sources → SQL/shell/file/HTML/include/LDAP sinks). Plain Psalm knows only superglobals as sources; frameworks read input through request objects, so the Symfony plugin supplies HttpFoundation source models. Laravel's plugin boots the application and cannot run offline without dependencies, so Laravel targets get superglobals only. PHPStan was considered and left out: it is a type checker with no security rules or taint analysis | MIT |
| `gosec` | go | gosec v2.27.1, all rules | the standard free Go security linter (golangci-lint ships it) | Apache-2.0 |
| `codeql` | go | CodeQL bundle v2.25.6, `go-security-extended` suite | the strongest free dataflow engine; no PHP support. The database is built by tracing `go build ./...`, not the autobuilder, which would run the project's Makefile (writes into the read-only target, runs project scripts) | GitHub CodeQL Terms and Conditions, see below |
| `snyk` (optional) | php, go | Snyk CLI 1.1305.2, `snyk code test` | a commercial SAST with a free tier | proprietary SaaS, see below |

Not included: Progpilot (PHP taint, little maintenance), govulncheck (dependency CVEs, not code bugs; needs the vuln DB), SonarQube Community (needs a server; its PHP/Go security rules are mostly in paid editions).

**CodeQL license.** The CodeQL CLI is free for analysing OSI-licensed open-source code and for academic research. Automated database creation (CI/CD-like runs) is covered when the open-source codebase is hosted and maintained on GitHub.com; the terms also forbid redistributing the CLI or offering it as a hosted service, and they have no clause against publishing benchmark results. All targets are public OSI-licensed projects hosted on GitHub.com, so the arm is in scope; the bundle is downloaded at image build time and never redistributed. The pre-freeze bundle is x86_64-only, so on arm64 hosts it runs under emulation (`platform: linux/amd64`), which makes it slow but does not change results. CodeQL does not support PHP, so it covers only Go targets.

**Snyk.** Snyk Code needs the user's own Snyk account and uploads the target's code to Snyk's cloud. The bench prepares it like the Cursor runner: `scripts/snyk_login.sh` runs `snyk auth --auth-type=token` inside the arm's image with HOME in `~/.config/security-audit-arena/snyk-home` (outside the repo; token flow because a container cannot receive OAuth's localhost callback); each run gets its own copy of that folder; the cell's egress proxy tunnels only `*.snyk.io`; the stored token is redacted from run files. However, Snyk's Terms of Service prohibit using the services to perform "benchmarking activities" (§2(i)) and treat performance-test results as Snyk's confidential information (§7.1). The arm is therefore marked `publish: false`: `arena summary` leaves it out, and it is not part of the published baseline unless Snyk gives written permission. The free plan also limits Snyk Code to 100 tests a month.

## 3. Runners

Each runner is described by `runners/<name>.yaml`:
- the headless launch command;
- the model and its cutoff;
- how skills are installed;
- where token usage comes from;
- which settings folder to mount.

| Runner | Launch | Usage | Skills |
|---|---|---|---|
| claude | `claude -p --output-format stream-json` | `modelUsage`, `total_cost_usd` include subagents; `usage` does **not** | skills folder in `CLAUDE_CONFIG_DIR`; loading verified via the `system/init` event |
| cursor-agent (`cursor-grok`) | `cursor-agent -p --output-format stream-json --force` in docker | `result.usage` (tokens, no cost) | personal skills in `~/.cursor/skills` (read-only mount); use checked in the transcript |
| gemini | `gemini -p`, JSON output | to check | to check |
| opencode | `opencode run` | to check (session export exists) | to check |
| tool (`tool`) | the arm's command in the arm's image, see §2a | none: 0 tokens, $0, wall time | n/a (rule packs mounted at `/work/rules`) |

**Auth.** The user logs into each CLI once on their machine. The bench passes credentials to the run without reading or logging them; for `claude`, the token stays outside the container (see §7).

## 4. Repeats

- N=3 per cell by default, flag `--repeats`.
- Results on 1–3 targets are marked preliminary.

## 5. Scoring

**Stage 1. Known vulnerabilities: location.** Deterministic: the same file and an overlap with the fix lines ±15, or the same function. This shows only that a finding is near the bug.

**Stage 1b. Mechanism check (`arena judge-export`, `judge-import`).** Two judges independently read all findings, shuffled and without arm, runner or run labels, next to the ground-truth `mechanism` and the fix diffs. A bug is found only if both say "full": the finding describes the same root cause. For a bug that bundles several defects, one of them is enough. Disagreements are stored and not counted. Verdicts are bound to the hash of `findings.json`. On the first 144 findings location matching alone had credited 85 bug hits; 69 survived.

**Stage 2. Dedup.** Findings of all runs of one target are grouped by root cause: anchor file + function + CWE, then a comparison of mechanisms (modelled on `mantis-dedupe`).

**Stage 3. Remaining clusters: real or not.**
- Each cluster is labelled once for the whole matrix.
- Arm and runner labels are hidden.
- First a blind panel of two cheap models from a different family than the runner.
- An expensive judge is called only when the panel disagrees or a cluster claims MEDIUM or higher.

**Severity** follows the bench's rubric (based on `mantis-calibrate`); the tool's own rating is not used.

**Judge calibration:** once, on a labelled set; the agreement (κ) is published.

## 6. Metrics

- **Recall on known vulnerabilities:** mean ± spread over repeats, and the union over k repeats.
- **Precision:** share of clusters the judges consider real. An estimate, not ground truth.
- **Cost:**
  - tokens, cost, time, tool calls;
  - cost per real finding.
- **Recall-vs-cost chart** per arm and runner.

## 7. Isolation and reproducibility

- **One container per run:**
  - non-root user;
  - the target mounted read-only, no sibling folders;
  - neutral paths inside: `/work/target`, `/work/out`.
- **Network**: tool arms run with `--network none` (§2a). Agent runs: only the runner provider's API (an egress proxy that injects the token, see below). For claude also `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`.
- **Empty config per run:** no user settings, memory or hooks except those the arm brings.
- **The run's `manifest.json`** records runner, model and skill versions, the target commit and flags.
- **Kept:** the raw transcript, `findings.json`, `usage.json`, `manifest.json`.

**Execution policy.** By default arms have Bash, and target code may be built and run, but only inside the run's isolated container:
- a per-run internal Docker network; the only way out is an egress proxy that allows `api.anthropic.com:443` only;
- the real token is never in the container: the container holds a dummy token and the proxy swaps in the real one; requests with foreign keys or to other hosts are rejected;
- the target is mounted read-only, dependencies are installed ahead of time (`composer install --no-scripts --no-plugins` and the like), writes go to `/work/out` and `/work/scratch`;
- claude settings and the methodology's skills are read-only, and their hashes are checked after the run;
- artifacts are collected without symlinks and special files.

The policy is recorded in `manifest.json` (`execution_policy`, `isolation`). `--isolation host` (no shell, read-only) remains for comparison; results of different modes are never mixed in one table. Extra containers (databases etc.) are not allowed yet.

## 8. Interface

```
arena run     --targets small --runners claude --arms control,cloudflare-quick,mantis-lite --repeats 3
arena run     --targets small --runners tool --arms semgrep,psalm,gosec,codeql --repeats 1   # static analyzers, §2a
arena score   --run <run-id>
arena summary --runs <run-id> --out results/<run-id>.md
```

## 9. Publication

**In git:**
- the bench code, `targets.yaml`, arm and runner definitions, prompts;
- run results (summaries, later judge verdicts) only after a check for secrets and local paths, and subject to the disclosure rule; arms marked `publish: false` (snyk, whose terms forbid benchmarking) are left out of summaries.

**Not in git:**
- target snapshots, copies of skills and analyzer rule packs: downloaded at a pinned commit (the Semgrep rules' license forbids redistribution); analyzer binaries and query bundles live only in locally built images;
- raw runs and transcripts;
- any data from private projects.

## 10. First runs

1. **Smoke:** target `filegator`, runner `claude`, arms `control`, `cloudflare-quick`, `mantis-lite`, N=1. Checks the harness, skill loading, token accounting and the findings format. Done: [results/smoke-docker-20261204.md](results/smoke-docker-20261204.md).
2. **Small:** targets `tastyigniter-payregister`, `filegator`, `pgedge-rag`; same arms; N=3. Round 1 done: [results/small-20261204.md](results/small-20261204.md).
3. **Static analyzers** (tool arms, §2a): `semgrep`, `psalm`, `gosec`, `codeql` on the same targets, N=1: 1 of 13 known issues (Psalm + Symfony plugin: GHSA-h3qf). An independent review checked coverage, offline rules (canaries), normalization and scoring. Done: [results/sast-20261206.md](results/sast-20261206.md).
4. Stages 2–3 of scoring.
5. Other runners on the same targets.

## 11. Open questions

- gemini and opencode: how to install skills and where to get usage.
- cursor-agent: account-level user rules cannot be disabled; whether `result.usage` includes subagents is undocumented.
- The "provider API only" network filter: each runner has its own hosts.
- Cost: one smoke run of all three arms costs ~$25 at API list price, ~20× the initial estimate (cache reads dominate the token count).
