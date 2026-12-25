"""Compare each methodology with several control runs that cost the same money.

From the published verdicts:
  uv run python scripts/equal_cost.py results/data/verdicts-20261225.json
From your own runs (run `arena judge-import` and `arena score` first):
  uv run python scripts/equal_cost.py <run-id>,<run-id>
"""
import collections
import json
import random
import sys
from pathlib import Path

RUNS = Path(__file__).resolve().parent.parent / "runs"
ARMS = ("control", "mantis-lite", "cloudflare-quick")


def mean(v):
    return sum(v) / len(v)


def load(run_ids):
    cells, bugs = collections.defaultdict(list), collections.defaultdict(set)
    for run in run_ids:
        for mf in sorted((RUNS / run).glob("*/claude/*/r*/manifest.json")):
            target, arm = mf.parts[-5], mf.parts[-3]
            if arm not in ARMS or json.loads(mf.read_text())["status"] != "ok":
                continue
            score = json.loads((mf.parent / "score_stage1.json").read_text())
            if not all(b["judged"] for b in score):
                raise SystemExit(f"not judged: {mf.parent}")
            bugs[target] |= {b["ghsa"] for b in score}
            cost = json.loads((mf.parent / "usage.json").read_text())["total_cost_usd"]
            cells[target, arm].append(({b["ghsa"] for b in score if b["found"]}, cost))
    return cells, bugs


def load_published(path):
    """A bug counts for a run when all judges gave "full" to the same finding."""
    data = json.loads(Path(path).read_text())
    bugs = {t: set(b) for t, b in data["bugs"].items()}
    cells = collections.defaultdict(list)
    for r in data["runs"]:
        found = set()
        for per_judge in r["verdicts"]:
            found |= set.intersection(*[{b for b, v in j.items() if v == "full"} for j in per_judge])
        cells[r["target"], r["arm"]].append((found & bugs[r["target"]], r["cost_usd"]))
    return cells, bugs


def union_of(control, k, draws=2000):
    """Mean number of distinct bugs found by k control runs picked at random."""
    return mean([len(set().union(*[r[0] for r in random.sample(control, k)])) for _ in range(draws)])


def main():
    random.seed(7)
    src = sys.argv[1]
    cells, bugs = load_published(src) if src.endswith(".json") else load(src.split(","))
    total = sum(map(len, bugs.values()))
    ctl = {t: cells[t, "control"] for t in bugs}
    unit = {t: mean([r[1] for r in ctl[t]]) for t in bugs}
    print(f"{len(bugs)} targets, {total} bugs")
    for k in (1, 2, 3, 5, 10, 20):
        print(f"control x{k}: {sum(union_of(ctl[t], k) for t in bugs):.1f} bugs, ${k * sum(unit.values()):.0f}")
    for arm in ARMS[1:]:
        per = {}
        for t in bugs:
            cost = mean([r[1] for r in cells[t, arm]])
            k = max(1, min(len(ctl[t]), round(cost / unit[t])))
            per[t] = ([len(r[0]) for r in cells[t, arm]], union_of(ctl[t], k), cost)
        # bootstrap over targets, and over the methodology's own runs inside a target
        diffs = []
        for _ in range(10000):
            pick = random.choices(list(bugs), k=len(bugs))
            d = sum(mean(random.choices(per[t][0], k=len(per[t][0]))) - per[t][1] for t in pick)
            diffs.append(d / sum(len(bugs[t]) for t in pick) * total)
        diffs.sort()
        print(f"{arm}: {sum(mean(p[0]) for p in per.values()):.1f} bugs, ${sum(p[2] for p in per.values()):.0f}; "
              f"control for the same money: {sum(p[1] for p in per.values()):.1f}; "
              f"difference, 95% interval: {diffs[250]:.1f} to {diffs[9750]:.1f}")


if __name__ == "__main__":
    main()
