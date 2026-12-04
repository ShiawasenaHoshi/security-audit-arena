"""Сводка результатов в Markdown (детерминированно, без LLM).

По каждой цели: таблица плечо × повтор (найдено ли каждое известное), затем агрегаты по плечу:
полнота по эталону (среднее по повторам и объединение повторов), токены, цена, время.
Находки, не совпавшие ни с одной записью эталона, показываются только числом (правило раскрытия, DESIGN.md).
"""
from __future__ import annotations

import json
import statistics as st
from collections import defaultdict
from pathlib import Path

ARM_ORDER = ["control", "mantis-lite", "cloudflare-quick"]


def _load_rows(run_roots: list[Path]) -> list[dict]:
    rows = []
    for root in run_roots:
        for m in sorted(root.glob("*/*/*/r*/manifest.json")):
            d = m.parent
            man = json.loads(m.read_text())
            sc = d / "score_stage1.json"
            if not sc.exists():
                continue
            score = json.loads(sc.read_text())
            usage = json.loads((d / "usage.json").read_text())
            findings = json.loads((d / "findings.json").read_text())
            matched = {h["finding"] for k in score for h in k["hits"]}
            rows.append({
                "run": root.name, "target": man["cell"]["target"], "arm": man["cell"]["arm"],
                "rep": man["cell"]["repeat"], "status": man.get("status"), "accepted": man.get("accepted"),
                "isolation": (man.get("isolation") or {}).get("mode"),
                "score": {k["ghsa"]: k for k in score},
                "findings": len(findings), "unmatched": len([i for i in range(len(findings)) if i not in matched]),
                "tokens": usage.get("tokens_all") or 0, "cost": usage.get("total_cost_usd"),
                "wall_s": usage.get("wall_s") or 0,
            })
    return rows


def _fmt_tok(n: float) -> str:
    return f"{n / 1e6:.2f} млн"


def render(run_roots: list[Path], targets_meta: dict, title: str) -> str:
    rows = [r for r in _load_rows(run_roots) if r["isolation"] == "docker"]
    by_t = defaultdict(list)
    for r in rows:
        by_t[r["target"]].append(r)
    out = [f"# {title}", "",
           "Сводка сгенерирована `arena summary` из `runs/` (сырые прогоны не публикуются). "
           "Изоляция: docker, исполнение кода цели разрешено внутри контейнера, сеть — только API. "
           "Раннер: Claude Code, claude-opus-5-5, effort high.", "",
           "Обозначения: ✓ — найдено (в скобках лучшая уверенность), · — не найдено. "
           "«Сверх эталона» — находки, не совпавшие ни с одной записью `known[]`; "
           "только число, без деталей (правило раскрытия). Цена — `total_cost_usd` по прайсу API; "
           "прогоны по подписке. Этап 1 — детерминированный матч (файл + строки фикса ±15 или функция), "
           "возможны ложные совпадения в соседнем коде.", ""]
    total_cost = sum(r["cost"] or 0 for r in rows)
    out += [f"Всего прогонов: {len(rows)}, принято: {sum(1 for r in rows if r['accepted'])}, "
            f"цена по прайсу API: ${total_cost:.2f}.", ""]
    for t in sorted(by_t, key=lambda x: list(targets_meta).index(x) if x in targets_meta else 99):
        trs = by_t[t]
        known = [k["ghsa"] for k in targets_meta.get(t, {}).get("known", [])]
        src = {k["ghsa"]: k.get("source", "ghsa") for k in targets_meta.get(t, {}).get("known", [])}
        out += [f"## {t}", ""]
        short = {g: (g if not g.startswith("GHSA") else g[:9]) for g in known}
        hdr = ["плечо", "повтор", "статус"] + [short[g] + ("*" if src[g] != "ghsa" else "") for g in known] + [
            "находок", "сверх эталона", "токены", "$", "мин"]
        out += ["| " + " | ".join(hdr) + " |", "|" + "---|" * len(hdr)]
        arms = sorted({r["arm"] for r in trs}, key=lambda a: ARM_ORDER.index(a) if a in ARM_ORDER else 9)
        for a in arms:
            for r in sorted((x for x in trs if x["arm"] == a), key=lambda x: x["rep"]):
                cells = []
                for g in known:
                    k = r["score"].get(g)
                    cells.append(f"✓ ({k.get('best_confidence') or '?'})" if k and k["found"] else "·")
                out.append("| " + " | ".join([a, f"r{r['rep']}", r["status"] + ("" if r["accepted"] else " ✗")]
                                             + cells + [str(r["findings"]), str(r["unmatched"]), _fmt_tok(r["tokens"]),
                                                        f"{r['cost']:.2f}" if r["cost"] is not None else "—",
                                                        f"{r['wall_s'] / 60:.1f}"]) + " |")
        out += ["", "Агрегаты по плечу (только принятые прогоны):", "",
                "| плечо | повторов | полнота, среднее ± ст.откл. | полнота, объединение повторов | $ / прогон | млн токенов / прогон | мин / прогон |",
                "|---|---|---|---|---|---|---|"]
        for a in arms:
            ok = [x for x in trs if x["arm"] == a and x["accepted"]]
            if not ok or not known:
                continue
            rec = [sum(1 for g in known if x["score"].get(g, {}).get("found")) / len(known) for x in ok]
            union = sum(1 for g in known if any(x["score"].get(g, {}).get("found") for x in ok)) / len(known)
            sd = st.pstdev(rec) if len(rec) > 1 else 0.0
            out.append(f"| {a} | {len(ok)} | {st.mean(rec):.2f} ± {sd:.2f} | {union:.2f} | "
                       f"{st.mean([x['cost'] or 0 for x in ok]):.2f} | {st.mean([x['tokens'] for x in ok]) / 1e6:.2f} | "
                       f"{st.mean([x['wall_s'] for x in ok]) / 60:.1f} |")
        legend = [f"{short[g]}{'*' if src[g] != 'ghsa' else ''} = {g} ({src[g]})" for g in known]
        out += ["", "Эталон: " + "; ".join(legend) + ". * — не из глобальной базы GHSA.", ""]
    return "\n".join(out) + "\n"
