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

**A tool arm** defines the launch command and an adapter that converts its output to `findings.json`.

**`findings.json` schema:** `file`, `lines`, `function`, `cwe`, `mechanism`, `severity`, `confidence`. If a methodology writes its own report format, a normalizer converts it to the schema without adding or dropping findings.

**The same for all arms in a cell:**
- the same model and effort;
- the same inputs (no repo name, no commit);
- no web;
- one execution policy (§7): by default target code may be run, but only inside the isolated container;
- the same cost or time ceiling.

**Control ×k at equal cost.** The union of findings of k control runs, with k chosen so that their total cost ≈ one run of the methodology. It is computed from repeats that already exist and needs no extra runs. The bench's main question: is a methodology better than several control runs for the same money?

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

**Auth.** The user logs into each CLI once on their machine. The bench passes credentials to the run without reading or logging them; for `claude`, the token stays outside the container (see §7).

## 4. Repeats

- N=3 per cell by default, flag `--repeats`.
- Results on 1–3 targets are marked preliminary.

## 5. Scoring

**Stage 1. Known vulnerabilities: the main metric, no judge.** First deterministic: the same file and an overlap with the fix lines ±15, or the same function, plus the CWE family. If that fails, an LLM matcher compares the finding with the `mechanism` field of the ground truth.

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
- **Network**: only the runner provider's API (an egress proxy that injects the token, see below). For claude also `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`.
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
arena score   --run <run-id>
arena summary --runs <run-id> --out results/<run-id>.md
```

## 9. Publication

**In git:**
- the bench code, `targets.yaml`, arm and runner definitions, prompts;
- run results (summaries, later judge verdicts) only after a check for secrets and local paths, and subject to the disclosure rule.

**Not in git:**
- target snapshots and copies of skills: downloaded at a pinned commit;
- raw runs and transcripts;
- any data from private projects.

## 10. First runs

1. **Smoke:** target `filegator`, runner `claude`, arms `control`, `cloudflare-quick`, `mantis-lite`, N=1. Checks the harness, skill loading, token accounting and the findings format. Done: [results/smoke-docker-20261204.md](results/smoke-docker-20261204.md).
2. **Small:** targets `tastyigniter-payregister`, `filegator`, `pgedge-rag`; same arms; N=3. Round 1 done: [results/small-20261204.md](results/small-20261204.md).
3. Stages 2–3 of scoring.
4. Other runners on the same targets.

## 11. Open questions

- gemini and opencode: how to install skills and where to get usage.
- cursor-agent: account-level user rules cannot be disabled; whether `result.usage` includes subagents is undocumented.
- The "provider API only" network filter: each runner has its own hosts.
- Cost: one smoke run of all three arms costs ~$25 at API list price, ~20× the initial estimate (cache reads dominate the token count).
