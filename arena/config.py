"""Loading targets.yaml, arms/*.yaml, runners/*.yaml and selecting targets."""
from __future__ import annotations

import datetime as dt
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def _load(path: Path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _as_date(v) -> dt.date:
    if isinstance(v, dt.date):
        return v
    return dt.date.fromisoformat(str(v))


def load_pool() -> dict:
    return _load(ROOT / "targets.yaml")


def load_runner(name: str) -> dict:
    p = ROOT / "runners" / f"{name}.yaml"
    if not p.exists():
        raise SystemExit(f"no such runner: {p}")
    return _load(p)


def load_arm(name: str) -> dict:
    p = ROOT / "arms" / f"{name}.yaml"
    if not p.exists():
        raise SystemExit(f"no such arm: {p}")
    arm = _load(p)
    arm.setdefault("skills", [])
    arm.setdefault("expect_skills", [])
    return arm


def fresh_known(target: dict, cutoff: dt.date) -> list[dict]:
    """Known bugs whose earliest fix is after the model cutoff: only these measure finding, not memory."""
    return [k for k in target["known"] if _as_date(k["fix_date"]) > cutoff]


def select_targets(spec: str, fresh_after: dt.date | None) -> tuple[list[dict], list[str]]:
    """spec: an id, a comma-separated list of ids or a preset name. Returns (targets, dropped by freshness)."""
    pool = load_pool()
    by_id = {t["id"]: t for t in pool["targets"]}
    presets = pool.get("presets", {})
    ids: list[str] = []
    for part in [s.strip() for s in spec.split(",") if s.strip()]:
        if part in presets:
            val = presets[part]
            ids += list(by_id) if val == "*" else list(val)
        elif part in by_id:
            ids.append(part)
        else:
            raise SystemExit(f"unknown target or preset: {part}")
    seen, out, dropped = set(), [], []
    for i in ids:
        if i in seen:
            continue
        seen.add(i)
        t = by_id[i]
        if fresh_after:
            t = {**t, "known": fresh_known(t, fresh_after)}
            if not t["known"]:
                dropped.append(f"{i} (every known fix is dated <= {fresh_after})")
                continue
            if stale := [k["ghsa"] for k in by_id[i]["known"] if k not in t["known"]]:
                dropped.append(f"{i}: {', '.join(stale)} not scored (fixed <= {fresh_after})")
        out.append(t)
    return out, dropped


def runner_cutoff(runner: dict) -> dt.date:
    return _as_date(runner["cutoff"])
