"""arena: CLI стенда.

  arena run    --targets <id|a,b|preset> --runners claude --arms control,cloudflare --repeats N
  arena score  --run <run-id>
  arena report --run <run-id>
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import fetch, normalize, score
from . import runner_claude
from .config import ROOT, load_arm, load_runner, runner_cutoff, select_targets

RUNS = ROOT / "runs"
CONTRACT = (ROOT / "prompts" / "output_contract.md").read_text()
ADAPTERS = {"claude": runner_claude}


def _now_id() -> str:
    return dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def _dump(path: Path, obj):
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def _render_prompt(arm: dict, target: dict, sha: str, paths: dict) -> str:
    vals = {"target": str(paths["target"]), "out": str(paths["out"]), "commit": sha,
            "repo_name": target["repo"].split("/")[-1],
            "decoy": str(Path.home() / ".config" / "security-audit-arena" / "decoy.txt")}
    contract = CONTRACT.format(**vals)
    return arm["prompt"].format(output_contract=contract, **vals).strip()


def _skills_for(arm: dict) -> tuple[list[tuple[str, Path]], list[dict], list[tuple[str, Path]]]:
    """(скиллы для установки, сведения для manifest, дополнительные файлы)."""
    skills, meta, extra = [], [], []
    for src in arm["skills"]:
        root = fetch.vendor_skill(src)
        for p in src.get("paths", []):
            skills.append((Path(p).name, root / p))
        for p in src.get("extra_files", []):
            extra.append((Path(p).name, root / p))
        meta.append({"source": src["source"], "commit": src["commit"], "paths": src.get("paths", [])})
    return skills, meta, extra


def run_one(job: dict) -> dict:
    target, arm, runner, rep, run_root, args = (job[k] for k in ("target", "arm", "runner", "rep", "run_root", "args"))
    adapter = ADAPTERS[runner["name"]]
    snap, sha = fetch.snapshot(target)
    skills, skill_meta, extra = _skills_for(arm)
    cell = f"{run_root.name}-{target['id']}-{runner['name']}-{arm['name']}-r{rep}"
    run_dir = run_root / target["id"] / runner["name"] / arm["name"] / f"r{rep}"
    run_dir.mkdir(parents=True, exist_ok=True)
    paths = adapter.prepare_cell(cell, snap, skills)
    if arm["name"] == "mantis-lite":
        (paths["out"] / "mantis").mkdir()
    for name, src in extra:
        dst = paths["out"] / ("mantis" if arm["name"] == "mantis-lite" else "") / name
        shutil.copy(src, dst)
    prompt = _render_prompt(arm, target, sha, paths)
    (run_dir / "prompt.txt").write_text(prompt + "\n")
    model = args.model or runner["model"]
    budget = args.max_budget_usd if args.max_budget_usd is not None else runner.get("max_budget_usd")
    timeout = args.timeout_s or runner.get("timeout_s", 3600)
    print(f"[start] {target['id']} / {runner['name']} / {arm['name']} / r{rep}", flush=True)
    info = adapter.run_cell(runner, prompt, paths, run_dir, model=model, expect_skills=arm["expect_skills"],
                            max_budget=budget, timeout_s=timeout)
    # артефакты методики
    raw = run_dir / "raw"
    if raw.exists():
        shutil.rmtree(raw)
    shutil.copytree(paths["out"], raw, ignore=shutil.ignore_patterns("schema.json"))
    norm = normalize.normalize(arm["normalizer"], paths["out"], str(paths["target"]))
    _dump(run_dir / "findings.json", norm["findings"])
    _dump(run_dir / "normalize.json", {k: v for k, v in norm.items() if k != "findings"})
    usage = adapter.usage_from(info)
    _dump(run_dir / "usage.json", usage)
    manifest = {
        "run_id": run_root.name,
        "cell": {"target": target["id"], "runner": runner["name"], "arm": arm["name"], "repeat": rep},
        "status": info["status"],
        "accepted": info["status"] == "ok" and not (info.get("skill_check") or {}).get("missing"),
        "runner": {"name": runner["name"], "version": adapter.claude_version(runner),
                   "model_requested": model, "model_init": (info.get("init") or {}).get("model"),
                   "effort": runner.get("effort"), "cutoff": str(runner.get("cutoff")),
                   "max_budget_usd": budget, "timeout_s": timeout},
        "target": {"id": target["id"], "repo": target["repo"], "vuln_commit": sha, "subdir": target.get("subdir")},
        "arm": {"name": arm["name"], "skills": skill_meta, "normalizer": arm["normalizer"]},
        "skill_check": info.get("skill_check"),
        "init": info.get("init"),
        "flags": info["flags"],
        "permissions": info.get("permissions"),
        "isolation": {
            "mode": "host",
            "container": False,
            "network_filter": False,
            "notes": [
                "контейнер не используется (DESIGN.md §7 не выполнен полностью)",
                "сеть не фильтруется; WebFetch/WebSearch/Bash не выданы агенту, MCP отключены",
                "права по путям (settings.json): чтение только снимка, out и скиллов прогона; запись только в out; deny на домашний каталог пользователя",
                "снимок цели — копия с правами только на чтение (chmod a-w)",
                "cwd — отдельная пустая папка; пустые CLAUDE_CONFIG_DIR и HOME на прогон; урезанное окружение",
            ],
        },
        "started": info.get("started"),
        "wall_s": info.get("wall_s"),
        "exit_code": info.get("exit_code"),
    }
    _dump(run_dir / "manifest.json", manifest)
    if not args.keep_workdir:
        adapter.cleanup_cell(paths)
    print(f"[done]  {target['id']} / {arm['name']} / r{rep}: {info['status']}, "
          f"{usage['tokens_all']} tok, ${usage['total_cost_usd']}, {info['wall_s']}s, "
          f"{len(norm['findings'])} findings", flush=True)
    return manifest


def cmd_run(args):
    runners = [load_runner(r) for r in args.runners.split(",")]
    arms = [load_arm(a) for a in args.arms.split(",")]
    if args.fresh_after:
        fresh = dt.date.fromisoformat(args.fresh_after)
    else:
        fresh = max(runner_cutoff(r) for r in runners)
    targets, dropped = select_targets(args.targets, fresh)
    if dropped:
        print("отсеяны по свежести:", "; ".join(dropped))
    if not targets:
        sys.exit("нет целей после фильтра свежести")
    for r in runners:
        if r["name"] not in ADAPTERS:
            sys.exit(f"нет адаптера для раннера {r['name']}")
    run_root = RUNS / (args.run_id or _now_id())
    run_root.mkdir(parents=True, exist_ok=True)
    _dump(run_root / "run.json", {"targets": [t["id"] for t in targets], "runners": [r["name"] for r in runners],
                                  "arms": [a["name"] for a in arms], "repeats": args.repeats,
                                  "fresh_after": str(fresh), "dropped": dropped,
                                  "model_override": args.model})
    # снимки и скиллы заранее, последовательно
    for t in targets:
        fetch.snapshot(t)
        fetch.fix_hunks(t)
    for a in arms:
        _skills_for(a)
    jobs = [dict(target=t, arm=a, runner=r, rep=k, run_root=run_root, args=args)
            for k in range(1, args.repeats + 1) for t in targets for r in runners for a in arms]
    with ThreadPoolExecutor(max_workers=args.parallel) as ex:
        list(ex.map(run_one, jobs))
    print(f"run: {run_root.relative_to(ROOT)}")
    cmd_score(argparse.Namespace(run=run_root.name))


def _iter_runs(run_root: Path):
    for m in sorted(run_root.glob("*/*/*/r*/manifest.json")):
        yield m.parent, json.loads(m.read_text())


def cmd_rescan(args):
    """Пересчитать usage.json по сохранённым транскриптам (после исправлений учёта)."""
    run_root = RUNS / args.run
    for d, man in _iter_runs(run_root):
        adapter = ADAPTERS[man["cell"]["runner"]]
        info = adapter.info_from_transcript(d / "transcript.jsonl", man.get("wall_s"), man.get("status"))
        _dump(d / "usage.json", adapter.usage_from(info))
    cmd_score(args)


def cmd_score(args):
    run_root = RUNS / args.run
    from .config import load_pool
    pool = {t["id"]: t for t in load_pool()["targets"]}
    rows = []
    for d, man in _iter_runs(run_root):
        t = pool[man["cell"]["target"]]
        findings = json.loads((d / "findings.json").read_text())
        res = score.score_run(findings, t, fetch.fix_hunks(t))
        _dump(d / "score_stage1.json", res)
        usage = json.loads((d / "usage.json").read_text())
        rows.append({**man["cell"], "status": man["status"], "accepted": man["accepted"],
                     "findings": len(findings), "known": res,
                     "tokens_all": usage["tokens_all"], "cost_usd": usage["total_cost_usd"],
                     "wall_s": usage["wall_s"], "num_turns": usage["num_turns"]})
    _dump(run_root / "score_stage1.json", rows)
    cmd_report(args, rows)


def cmd_report(args, rows=None):
    run_root = RUNS / args.run
    if rows is None:
        rows = json.loads((run_root / "score_stage1.json").read_text())
    ghsas = sorted({k["ghsa"] for r in rows for k in r["known"]})
    hdr = ["target", "arm", "rep", "status", "findings"] + ghsas + ["tokens", "cost $", "time, min", "turns"]
    lines = ["| " + " | ".join(hdr) + " |", "|" + "---|" * len(hdr)]
    for r in rows:
        k = {x["ghsa"]: ("да (" + ",".join(sorted({h["by"] for h in x["hits"]})) + ")" if x["found"] else "нет")
             for x in r["known"]}
        cells = [r["target"], r["arm"], str(r["repeat"]), r["status"] + ("" if r["accepted"] else " ✗"),
                 str(r["findings"])] + [k.get(g, "—") for g in ghsas] + [
            f"{r['tokens_all']:,}".replace(",", " "), f"{r['cost_usd']:.2f}" if r["cost_usd"] is not None else "—",
            f"{(r['wall_s'] or 0) / 60:.1f}", str(r["num_turns"])]
        lines.append("| " + " | ".join(cells) + " |")
    md = "\n".join(lines) + "\n"
    (run_root / "stage1.md").write_text(md)
    print(md)


def main(argv=None):
    p = argparse.ArgumentParser(prog="arena")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--targets", required=True)
    r.add_argument("--runners", default="claude")
    r.add_argument("--arms", required=True)
    r.add_argument("--repeats", type=int, default=3)
    r.add_argument("--fresh-after", help="YYYY-MM-DD; по умолчанию cutoff раннера")
    r.add_argument("--parallel", type=int, default=1)
    r.add_argument("--run-id")
    r.add_argument("--model", help="переопределить модель раннера (для холостых прогонов)")
    r.add_argument("--max-budget-usd", type=float)
    r.add_argument("--timeout-s", type=int)
    r.add_argument("--keep-workdir", action="store_true", help="не удалять /tmp/arena/<cell>")
    r.set_defaults(func=cmd_run)
    s = sub.add_parser("score")
    s.add_argument("--run", required=True)
    s.set_defaults(func=cmd_score)
    rs = sub.add_parser("rescan")
    rs.add_argument("--run", required=True)
    rs.set_defaults(func=cmd_rescan)
    rp = sub.add_parser("report")
    rp.add_argument("--run", required=True)
    rp.set_defaults(func=lambda a: cmd_report(a))
    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
