"""Загрузка targets.yaml, arms/*.yaml, runners/*.yaml и выбор целей."""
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
        raise SystemExit(f"нет раннера: {p}")
    return _load(p)


def load_arm(name: str) -> dict:
    p = ROOT / "arms" / f"{name}.yaml"
    if not p.exists():
        raise SystemExit(f"нет плеча: {p}")
    arm = _load(p)
    arm.setdefault("skills", [])
    arm.setdefault("expect_skills", [])
    return arm


def select_targets(spec: str, fresh_after: dt.date | None) -> tuple[list[dict], list[str]]:
    """spec: id, список id через запятую или имя пресета. Возвращает (цели, отсеянные по свежести)."""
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
            raise SystemExit(f"неизвестная цель или пресет: {part}")
    seen, out, dropped = set(), [], []
    for i in ids:
        if i in seen:
            continue
        seen.add(i)
        t = by_id[i]
        if fresh_after and _as_date(t["fix_date"]) <= fresh_after:
            dropped.append(f"{i} (fix_date {t['fix_date']} <= {fresh_after})")
            continue
        out.append(t)
    return out, dropped


def runner_cutoff(runner: dict) -> dt.date:
    return _as_date(runner["cutoff"])
