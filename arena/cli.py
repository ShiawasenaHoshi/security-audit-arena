"""arena: CLI стенда.

  arena run    --targets <id|a,b|preset> --runners claude --arms control,cloudflare --repeats N
  arena score  --run <run-id>
  arena report --run <run-id>
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import fetch, normalize, score
from . import docker_env, runner_claude
from .config import ROOT, load_arm, load_runner, runner_cutoff, select_targets

RUNS = ROOT / "runs"
CONTRACT = (ROOT / "prompts" / "output_contract.md").read_text()
ADAPTERS = {"claude": runner_claude}


def _now_id() -> str:
    return dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def _dump(path: Path, obj):
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


TOOLCHAIN = {"php": "php 8.2 (cli, common extensions), composer, python3, node 22, git, ripgrep, jq, sqlite3, gcc/make",
             "go": "go 1.26.5 (GOFLAGS=-mod=vendor, offline), python3, node 22, git, ripgrep, jq, sqlite3, gcc/make",
             None: "python3, node 22, git, ripgrep, jq, sqlite3, gcc/make"}


def _render_prompt(arm: dict, target: dict, paths: dict, mode: str, deps: dict) -> str:
    # Всем плечам одни и те же вводные: без имени репозитория и без sha.
    v = paths["view"]
    vals = {"target": v["target"], "out": v["out"], "scratch": v["scratch"],
            "decoy": str(Path.home() / ".config" / "security-audit-arena" / "decoy.txt"),
            "toolchain": TOOLCHAIN.get(target.get("language"), TOOLCHAIN[None]),
            "deps_note": " with its dependencies preinstalled by the harness" if deps.get("deps") == "installed" else ""}
    env_note = (ROOT / "prompts" / f"env_{mode}.md").read_text().strip().format(**vals)
    arm_note = (arm.get("arm_notes") or {}).get(mode, "").strip().format(**vals)
    contract = CONTRACT.format(**vals)
    return arm["prompt"].format(output_contract=contract, env_note=env_note, arm_note=arm_note, **vals).strip()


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


RAW_LIMIT = 200 * 1024 * 1024  # потолок объёма артефактов методики, копируемых в runs/


def collect_out(src: Path, dst: Path) -> dict:
    """Безопасно забирает папку вывода агента: только обычные файлы и каталоги, без ссылок,
    FIFO и устройств, с потолком объёма. Пишущий в out агент (и код цели) не может так
    протащить в runs/ файлы хоста."""
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    skipped, total = [], 0
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        rel = Path(dirpath).relative_to(src)
        for d in list(dirnames):
            if (Path(dirpath) / d).is_symlink():
                skipped.append(str(rel / d) + " (symlink)")
                dirnames.remove(d)
            else:
                (dst / rel / d).mkdir(exist_ok=True)
        for fn in filenames:
            p = Path(dirpath) / fn
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode):
                skipped.append(str(rel / fn) + " (not a regular file)")
                continue
            if total + st.st_size > RAW_LIMIT:
                skipped.append(str(rel / fn) + " (size limit)")
                continue
            fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as fsrc, open(dst / rel / fn, "wb") as fdst:
                shutil.copyfileobj(fsrc, fdst)
            total += st.st_size
    return {"bytes": total, "skipped": skipped}


def _hash_tree(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            h.update(str(p.relative_to(root)).encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


def _cfg_hashes(cfg: Path) -> dict:
    return {"settings.json": hashlib.sha256((cfg / "settings.json").read_bytes()).hexdigest(),
            "skills": _hash_tree(cfg / "skills") if (cfg / "skills").exists() else None}


ACTIVE_CONTAINERS: set[str] = set()


def _kill_active(*_):
    for name in list(ACTIVE_CONTAINERS):
        subprocess.run(["docker", "kill", name], capture_output=True)


def run_one(job: dict) -> dict:
    target, arm, runner, rep, run_root, args = (job[k] for k in ("target", "arm", "runner", "rep", "run_root", "args"))
    adapter = ADAPTERS[runner["name"]]
    snap, sha = fetch.snapshot(target)
    mode = args.isolation or runner.get("isolation", "host")
    image, deps, net = None, {"deps": "none"}, None
    if mode == "docker":
        image = docker_env.image_for(runner, target)
        snap, deps = docker_env.prepare_deps(target, snap, image)
    skills, skill_meta, extra = _skills_for(arm)
    # нейтральный id: путь и имя контейнера не выдают цель и плечо
    cell = secrets.token_hex(6)
    run_dir = run_root / target["id"] / runner["name"] / arm["name"] / f"r{rep}"
    run_dir.mkdir(parents=True, exist_ok=True)
    model = args.model or runner["model"]
    budget = args.max_budget_usd if args.max_budget_usd is not None else runner.get("max_budget_usd")
    timeout = args.timeout_s or runner.get("timeout_s", 3600)
    manifest = {
        "run_id": run_root.name, "cell_id": cell,
        "cell": {"target": target["id"], "runner": runner["name"], "arm": arm["name"], "repeat": rep},
        "status": "harness_error", "accepted": False,
        "runner": {"name": runner["name"], "model_requested": model, "effort": runner.get("effort"),
                   "cutoff": str(runner.get("cutoff")), "max_budget_usd": budget, "timeout_s": timeout},
        "target": {"id": target["id"], "repo": target["repo"], "vuln_commit": sha, "subdir": target.get("subdir")},
        "arm": {"name": arm["name"], "skills": skill_meta, "normalizer": arm["normalizer"]},
        "execution_policy": EXEC_POLICY[mode],
    }
    paths, info, norm = None, {}, {"findings": []}
    try:
        paths = adapter.prepare_cell(cell, snap, skills, mode)
        state_dir = arm.get("state_dir")
        if state_dir:
            (paths["out"] / state_dir).mkdir()
        for name, src in extra:
            shutil.copy(src, paths["out"] / (state_dir or "") / name)
        hashes_before = _cfg_hashes(paths["cfg"])
        prompt = _render_prompt(arm, target, paths, mode, deps)
        (run_dir / "prompt.txt").write_text(prompt + "\n")
        docker_ctx = None
        if mode == "docker":
            net = docker_env.create_cell_network(cell)
            docker_ctx = {"network": net, "ca_cert": docker_env.ca_cert(), "dummy_token": docker_env.dummy_token()}
            ACTIVE_CONTAINERS.add(f"arena-{cell}")
        print(f"[start] {target['id']} / {runner['name']} / {arm['name']} / r{rep} (cell {cell})", flush=True)
        info = adapter.run_cell(runner, prompt, paths, run_dir, model=model, expect_skills=arm["expect_skills"],
                                max_budget=budget, timeout_s=timeout, mode=mode, cell_id=cell, image=image,
                                docker_ctx=docker_ctx)
        ACTIVE_CONTAINERS.discard(f"arena-{cell}")
        raw = run_dir / "raw"
        manifest["raw_collect"] = collect_out(paths["out"], raw)
        for name, _ in extra:  # схемы методики, положенные стендом, не артефакт прогона
            (raw / (state_dir or "") / name).unlink(missing_ok=True)
        hashes_after = _cfg_hashes(paths["cfg"])
        manifest["cfg_integrity"] = {"before": hashes_before, "after": hashes_after,
                                     "unchanged": hashes_before == hashes_after}
        norm = normalize.normalize(arm["normalizer"], raw, paths["view"]["target"])
        _dump(run_dir / "findings.json", norm["findings"])
        _dump(run_dir / "normalize.json", {k: v for k, v in norm.items() if k != "findings"})
        init = info.get("init") or {}
        manifest.update({
            "status": info["status"],
            "accepted": info["status"] == "ok" and not (info.get("skill_check") or {}).get("missing")
                        and manifest["cfg_integrity"]["unchanged"],
            "skill_check": info.get("skill_check"), "init": init,
            "flags": info["flags"], "permissions": info.get("permissions"),
            "started": info.get("started"), "wall_s": info.get("wall_s"), "exit_code": info.get("exit_code"),
        })
        manifest["runner"].update({"version": init.get("claude_code_version"), "model_init": init.get("model")})
    except Exception as e:  # прогон не должен молча пропадать из результатов
        manifest["error"] = f"{type(e).__name__}: {e}"
        manifest["traceback"] = traceback.format_exc()[-4000:]
        if not (run_dir / "findings.json").exists():
            _dump(run_dir / "findings.json", [])
    finally:
        if mode == "docker":
            subprocess.run(["docker", "rm", "-f", f"arena-{cell}"], capture_output=True)
            ACTIVE_CONTAINERS.discard(f"arena-{cell}")
            if net:
                docker_env.remove_cell_network(net)
        manifest["isolation"] = _isolation(mode, runner, image, deps)
        usage = adapter.usage_from(info) if info else {"tokens_all": 0, "total_cost_usd": None, "wall_s": None,
                                                         "num_turns": None, "status": "harness_error"}
        if info.get("transcript_usage"):
            usage["transcript_usage"] = info["transcript_usage"]
        _dump(run_dir / "usage.json", usage)
        # в docker-режиме настоящего токена в контейнере не было, проверяем всё равно
        manifest["secrets_redacted_files"] = adapter.redact_run(runner, run_dir)
        _dump(run_dir / "manifest.json", manifest)
        if paths and not args.keep_workdir:
            adapter.cleanup_cell(paths)
    print(f"[done]  {target['id']} / {arm['name']} / r{rep}: {manifest['status']}, "
          f"{usage.get('tokens_all')} tok, ${usage.get('total_cost_usd')}, {usage.get('wall_s')}s, "
          f"{len(norm['findings'])} findings", flush=True)
    return manifest


EXEC_POLICY = {
    "docker": "execution_allowed_in_container: агент и код цели исполняются только внутри изолированного "
              "контейнера; сеть — только до API провайдера через egress-прокси (DESIGN.md §7)",
    "host": "read_only_no_execution: без shell и исполнения кода, только чтение исходников",
}


def _isolation(mode: str, runner: dict, image: str | None, deps: dict) -> dict:
    if mode != "docker":
        return {"mode": "host", "container": False, "network_filter": False, "notes": [
            "контейнера нет; сеть не фильтруется; WebFetch/WebSearch/Bash не выданы агенту, MCP отключены",
            "права по путям (settings.json): чтение только снимка, out и скиллов прогона; запись только в out "
            "(кроме out/.claude); deny на домашний каталог пользователя; --setting-sources user",
            "снимок цели — копия с правами только на чтение; нейтральные пути /tmp/arena/<random>/",
            "пустые CLAUDE_CONFIG_DIR и HOME на прогон; урезанное окружение"]}
    d = runner.get("docker") or {}
    return {
        "mode": "docker", "container": True, "network_filter": True,
        "image": image, "image_id": docker_env.image_id(image) if image else None,
        "network": "arena-net-<cell> (--internal, своя на прогон)",
        "egress_proxy": docker_env.proxy_info(runner),
        "limits": {"cpus": d.get("cpus", 4), "memory": d.get("memory", "8g"), "pids": d.get("pids", 2048)},
        "target_deps": {k: v for k, v in deps.items() if k != "log_tail"},
        "notes": [
            "контейнер на прогон: --read-only rootfs, tmpfs /tmp и /home/agent, --cap-drop ALL, no-new-privileges, "
            "стандартный seccomp Docker, uid хоста (не root)",
            "цель смонтирована только для чтения в /work/target; запись: /work/out, /work/scratch, /work/cfg "
            "(settings.json и skills/ — только чтение, хеши сверяются после прогона)",
            "настоящего токена в контейнере нет: фиктивный токен, egress-прокси подставляет настоящий; "
            "запросы с чужими ключами и к другим хостам — 403; DNS наружу не резолвится",
            "Bash и исполнение кода цели разрешены внутри контейнера; WebFetch/WebSearch/MCP — нет",
            "артефакты забираются без симлинков и спецфайлов, с потолком объёма",
        ],
    }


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
    _dump(run_root / f"run-{_now_id()}.json", {"targets": [t["id"] for t in targets], "runners": [r["name"] for r in runners],
                                  "arms": [a["name"] for a in arms], "repeats": args.repeats,
                                  "fresh_after": str(fresh), "dropped": dropped,
                                  "model_override": args.model, "isolation": args.isolation})
    # снимки и скиллы заранее, последовательно
    for t in targets:
        fetch.snapshot(t)
        fetch.fix_hunks(t)
    for a in arms:
        _skills_for(a)
    for r in runners:
        if (args.isolation or r.get("isolation", "host")) == "docker":
            docker_env.ensure_proxy(r)
            for t in targets:
                img = docker_env.image_for(r, t)
                docker_env.ensure_image(img)
                docker_env.prepare_deps(t, fetch.snapshot(t)[0], img)
    signal.signal(signal.SIGINT, lambda *a: (_kill_active(), sys.exit(130)))
    signal.signal(signal.SIGTERM, lambda *a: (_kill_active(), sys.exit(143)))
    jobs = [dict(target=t, arm=a, runner=r, rep=k, run_root=run_root, args=args)
            for k in range(args.rep_from, args.rep_from + args.repeats) for t in targets for r in runners for a in arms]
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
        u = adapter.usage_from(info)
        u["transcript_usage"] = info["transcript_usage"]
        _dump(d / "usage.json", u)
    cmd_score(args)


def cmd_silent(args):
    """Кандидаты в тихие фиксы по целям (только gh api)."""
    from . import silent
    targets, _ = select_targets(args.targets, None)
    res = {}
    for t in targets:
        c = silent.candidates(t)
        res[t["id"]] = c
        print(f"== {t['id']}: {len(c)} кандидатов")
        for x in c:
            print(f"  {'*' if x['strong'] else ' '} {x['sha']} {x['date']} {x['message'][:90]}  [{', '.join(x['code_files'][:3])}]")
    if args.out:
        _dump(Path(args.out), res)


def cmd_summary(args):
    from . import summary
    from .config import load_pool
    roots = [RUNS / r for r in args.runs.split(",") if (RUNS / r).exists()]
    for r in roots:
        cmd_score(argparse.Namespace(run=r.name), quiet=True)
    meta = {t["id"]: t for t in load_pool()["targets"]}
    Path(args.out).write_text(summary.render(roots, meta, args.title))
    print(f"summary: {args.out}")


def cmd_score(args, quiet: bool = False):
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
                     "isolation": (man.get("isolation") or {}).get("mode", "host"),
                     "findings": len(findings), "known": res,
                     "tokens_all": usage["tokens_all"], "cost_usd": usage["total_cost_usd"],
                     "wall_s": usage["wall_s"], "num_turns": usage["num_turns"]})
    _dump(run_root / "score_stage1.json", rows)
    if not quiet:
        cmd_report(args, rows)


def cmd_report(args, rows=None):
    run_root = RUNS / args.run
    if rows is None:
        rows = json.loads((run_root / "score_stage1.json").read_text())
    ghsas = sorted({k["ghsa"] for r in rows for k in r["known"]})
    hdr = ["target", "arm", "isolation", "rep", "status", "findings"] + ghsas + [
        "tokens", "cost $", "time, min", "turns"]
    lines = ["| " + " | ".join(hdr) + " |", "|" + "---|" * len(hdr)]
    for r in rows:
        k = {x["ghsa"]: (f"да ({x.get('best_confidence') or '?'})" if x["found"] else "нет") for x in r["known"]}
        cells = [r["target"], r["arm"], r.get("isolation", "host"), str(r["repeat"]), r["status"] + ("" if r["accepted"] else " ✗"),
                 str(r["findings"])] + [k.get(g, "—") for g in ghsas] + [
            f"{(r['tokens_all'] or 0):,}".replace(",", " "), f"{r['cost_usd']:.2f}" if r["cost_usd"] is not None else "—",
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
    r.add_argument("--rep-from", type=int, default=1, help="номер первого повтора (для дозапуска r2, r3…)")
    r.add_argument("--fresh-after", help="YYYY-MM-DD; по умолчанию cutoff раннера")
    r.add_argument("--parallel", type=int, default=1)
    r.add_argument("--run-id")
    r.add_argument("--model", help="переопределить модель раннера (для холостых прогонов)")
    r.add_argument("--max-budget-usd", type=float)
    r.add_argument("--timeout-s", type=int)
    r.add_argument("--isolation", choices=["docker", "host"], help="переопределить изоляцию раннера")
    r.add_argument("--keep-workdir", action="store_true", help="не удалять /tmp/arena/<cell>")
    r.set_defaults(func=cmd_run)
    s = sub.add_parser("score")
    s.add_argument("--run", required=True)
    s.set_defaults(func=cmd_score)
    sf = sub.add_parser("silent-fixes", help="кандидаты в тихие фиксы после vuln_commit (только gh api)")
    sf.add_argument("--targets", required=True)
    sf.add_argument("--out")
    sf.set_defaults(func=cmd_silent)
    sm = sub.add_parser("summary", help="сводка results/*.md по одному или нескольким run-id")
    sm.add_argument("--runs", required=True, help="run-id через запятую")
    sm.add_argument("--out", required=True)
    sm.add_argument("--title", default="Результаты")
    sm.set_defaults(func=cmd_summary)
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
