"""Scoring stage 1: deterministic matching of findings against known[] (DESIGN.md §5).

Match: a file from known.files AND (the finding's lines overlap this GHSA's fix ranges ±15
OR the same function). Ranges come from the diff of the fix commits (fix_commits), in old-version lines.
The main location and all extra locations[] of a finding count. An interval wider than MAX_SPAN
lines is not matched as a whole, only its ends (otherwise "the whole file" matches anything).
For each GHSA the best confidence among matched findings is kept.
Location alone also credits a different bug in nearby code; judge.py (stage 1b) checks the mechanism.
"""
from __future__ import annotations

TOL = 15
MAX_SPAN = 60
CONF_RANK = {"high": 3, "medium": 2, "low": 1}


def _norm(p: str | None) -> str:
    return (p or "").strip().removeprefix("./").lstrip("/")


def _same_file(a: str | None, b: str) -> bool:
    a, b = _norm(a), _norm(b)
    return bool(a) and (a == b or a.endswith("/" + b) or b.endswith("/" + a))


def _hit(a: int, b: int, ranges) -> bool:
    return any(a <= r[1] + TOL and b >= r[0] - TOL for r in ranges)


def _overlap(lines, ranges) -> bool:
    if not lines:
        return False
    a, b = (lines[0], lines[-1]) if isinstance(lines, list) else (lines, lines)
    if a is None:
        return False
    b = b if b is not None else a
    if b - a > MAX_SPAN:
        return _hit(a, a, ranges) or _hit(b, b, ranges)
    return _hit(a, b, ranges)


def _fn_eq(f: str | None, known_fn: str | None) -> bool:
    if not f or not known_fn:
        return False
    tail = f.replace("::", ".").replace("->", ".").split(".")[-1].split("(")[0].strip()
    return tail == known_fn


def match_one(finding: dict, known: dict, hunks: dict[str, list[list[int]]]) -> str | None:
    """hunks: the fix ranges of this particular GHSA."""
    """Returns the match reason ('lines'|'function') or None."""
    locs = [{"file": finding.get("file"), "lines": finding.get("lines")}]
    locs += [{"file": l.get("file"), "lines": [l.get("line"), l.get("line")]} for l in finding.get("locations") or []]
    for kf in known.get("files", []):
        ranges = hunks.get(kf, [])
        for loc in locs:
            if not _same_file(loc["file"], kf):
                continue
            if _overlap(loc["lines"], ranges):
                return "lines"
            if _fn_eq(finding.get("function"), known.get("function")):
                return "function"
    return None


def score_run(findings: list[dict], target: dict, hunks: dict, judged: dict | None = None) -> list[dict]:
    """judged: {finding index: bug ids} from judge.py. With it, "found" means the judges confirmed the mechanism;
    without it, "found" is the location match alone. found_location always keeps the latter."""
    rows = []
    for k in target.get("known", []):
        hits = []
        for i, f in enumerate(findings):
            why = match_one(f, k, hunks.get(k["ghsa"], {}))
            if why:
                hits.append({"finding": i, "by": why, "confidence": f.get("confidence")})
        near = bool(hits)
        if judged is not None:
            by = {h["finding"]: h["by"] for h in hits}
            hits = [{"finding": i, "by": f"judge+{by[i]}" if i in by else "judge", "confidence": f.get("confidence")}
                    for i, f in enumerate(findings) if k["ghsa"] in judged.get(i, ())]
        best = max((CONF_RANK.get(h["confidence"] or "", 0) for h in hits), default=0)
        best_conf = {v: k_ for k_, v in CONF_RANK.items()}.get(best)
        rows.append({"ghsa": k["ghsa"], "found": bool(hits), "found_location": near,
                     "judged": judged is not None, "best_confidence": best_conf, "hits": hits})
    return rows
