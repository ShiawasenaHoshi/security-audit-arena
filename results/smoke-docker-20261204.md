# Smoke 2026-12-04, docker: filegator × claude × {control, cloudflare-quick, mantis-lite}, N=1

Preliminary: one target and one repeat. This checks the harness; it does not compare methodologies.

- Runner: Claude Code 2.1.330, `claude-opus-5-5`, effort high, ceiling $40 / 90 min per run.
- Target: filegator/filegator @ c6715ff7897c, dependencies installed ahead of time (`composer install --no-scripts --no-plugins`).
- Isolation: docker. A per-run `--internal` network; the egress proxy allows only `api.anthropic.com` and injects the token; the container holds only a dummy token. Bash and target-code execution are allowed inside the container (DESIGN.md §7).
- All arms get the same inputs in the prompt: no repository name and no sha.

## Stage 1: known vulnerabilities, docker vs host

| arm | mode | findings | GHSA-f74m | GHSA-44r8 | tokens | cost $ | time, min | turns |
|---|---|---|---|---|---|---|---|---|
| control | host | 10 | yes | yes | 0.67M | 1.11 | 2.7 | 38 |
| control | docker | 5 | yes (medium) | yes (medium) | 1.46M | 1.23 | 4.0 | 27 |
| cloudflare (quick) | host | 5 | yes | yes | 16.1M | 18.17 | 29.0 | 70 |
| cloudflare-quick | docker | 8 | yes (high, confirmed) | yes (high, confirmed) | 24.7M | 20.90 | 21.6 | 88 |
| mantis-lite | host | 2 | yes | yes | 4.4M | 3.56 | 8.6 | 84 |
| mantis-lite | docker | 3 | yes (medium) | yes (high, VALID) | 5.8M | 3.64 | 9.8 | 56 |

In parentheses: the best confidence among matched findings. The match was recomputed from each GHSA's fix commits and checked by hand: in both modes every arm has a finding with the ground-truth mechanism. Tokens are the sum of `modelUsage` including subagents, 93–96% of them cache reads. Cost is `total_cost_usd` at API list price, although the runs used a subscription.

Note: the host run used the old prompts (repo name and sha were given to the methodologies but not to the control) and the old scoring.

## What changed in docker

- **Cloudflare started confirming findings.** On host all 5 findings were `needs_validation` with no severity. In docker 7 of 8 are `confirmed` (execution in the container, the `validate-*.cjs` validators passed, `run_status: complete`). Cost rose modestly, $18 → $21; time even went down, 29 → 22 min.
- **Mantis** reported 2 `VALID` findings and one `PROVISIONALLY_VALID`. The skill chain ran with Bash: 43 shell calls.
- **Control** reported fewer findings (5 vs 10), but more serious ones. It worked almost entirely through Bash (25 calls) and used Write once.
- All three arms in docker found an issue that is not among the known GHSAs. It later turned out to be a silent upstream fix (`242270b6`, "fix path traversal in escapeDots filter") and was added to `known[]`.

## Ground truth was incomplete

FileGator has at least two more GHSAs published after the cutoff that were missing from `known[]`: GHSA-h3qf-hr78-8c64 (LDAP injection) and GHSA-4r6c-gx7v-584w (sessions in the LDAP adapter). The arms found them: the control found the LDAP injection in both modes, cloudflare the LDAP session issues. Both have since been added to `known[]`.

## Isolation: verified

- **Extended harness check** (the same `docker run` as the agent's, but with a script):
  - only the dummy token is in the container (including `/proc/1/environ`);
  - outbound DNS does not work, there is no direct egress;
  - the proxy returns 403 for a foreign `x-api-key`, a foreign `Bearer` and other hosts;
  - writes to `settings.json`, the skills, the target and the rootfs are denied;
  - symlinks, FIFOs and directory links in the output folder are dropped at collection.
- **During the smoke** the proxy rejected no requests: the agents did not try to go anywhere else.
- **Hashes of claude settings and skills** match after the run. For the control the check first failed because of a harness bug: Docker created an empty `skills` mount point. The bug is fixed, and that run's manifest carries a note.
