"""Converting methodology reports to the bench's common findings.json schema.

Schema (DESIGN.md §2): file, lines [start, end], function, cwe, mechanism, severity, confidence.
Normalizers are deterministic: findings are neither added nor removed, except those explicitly
rejected by the methodology itself (rejected / FALSE_POSITIVE / DUPLICATE); those are kept
separately in dropped[] for transparency.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

SEVERITIES = {"critical", "high", "medium", "low", "info"}


def _rel(path: str | None, target_root: str) -> str | None:
    if not path:
        return None
    p = str(path).strip()
    for prefix in (target_root.rstrip("/") + "/", "/private" + target_root.rstrip("/") + "/"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    return p.removeprefix("./")


def _sev(v) -> str | None:
    if not v:
        return None
    v = str(v).lower()
    if v == "informational":
        v = "info"
    return v if v in SEVERITIES else None


def _item(file, lines, function, cwe, mechanism, severity, confidence, **extra) -> dict:
    d = {"file": file, "lines": lines, "function": function, "cwe": cwe, "mechanism": mechanism,
         "severity": severity, "confidence": confidence}
    d.update(extra)
    return d


def native(out_dir: Path, target_root: str) -> tuple[list[dict], list[dict], list[str]]:
    p = out_dir / "findings.json"
    if not p.exists():
        return [], [], ["findings.json not found"]
    data = json.loads(p.read_text())
    if isinstance(data, dict):
        data = data.get("findings", [])
    items = []
    for f in data:
        if not isinstance(f, dict):
            continue
        lines = f.get("lines")
        if isinstance(lines, int):
            lines = [lines, lines]
        items.append(_item(_rel(f.get("file"), target_root), lines, f.get("function"), f.get("cwe"),
                           f.get("mechanism"), _sev(f.get("severity")), f.get("confidence")))
    return items, [], []


def cloudflare(out_dir: Path, target_root: str) -> tuple[list[dict], list[dict], list[str]]:
    exact = out_dir / "security-audit" / "findings.json"
    cands = [exact] if exact.is_file() else sorted(
        c for c in out_dir.glob("**/findings.json") if "/agents/" not in str(c))
    if not cands:
        return [], [], ["skill's findings.json not found"]
    data = json.loads(cands[0].read_text())
    if isinstance(data, dict):
        data = data.get("findings", [])
    if not isinstance(data, list):
        raise ValueError("skill's findings.json: expected an array")
    items, dropped = [], []
    for f in data:
        if not isinstance(f, dict):
            continue
        verdict = f.get("verdict")
        trace = f.get("trace") or []
        sink = next((t for t in trace if t.get("kind") == "sink"), None) or (trace[-1] if trace else None)
        ev = f.get("evidence") or []
        anchor = sink or (ev[0] if ev else {})
        file = _rel(anchor.get("file"), target_root)
        # lines: all trace/evidence lines in the same file
        ls = [t.get("line") for t in trace + ev if _rel(t.get("file"), target_root) == file and t.get("line")]
        lines = [min(ls), max(ls)] if ls else None
        sev = ((f.get("severity") or {}).get("overall_severity") or {})
        sev = sev.get("score") if isinstance(sev, dict) else sev
        mech = " ".join(x for x in (f.get("title"), f.get("root_cause")) if x)
        it = _item(file, lines, (sink or {}).get("scope"), f.get("cwe"), mech, _sev(sev),
                   {"confirmed": "high", "needs_validation": "medium"}.get(verdict, "low"),
                   source_id=f.get("fingerprint"), source_verdict=verdict,
                   locations=[{"file": _rel(t.get("file"), target_root), "line": t.get("line")} for t in trace + ev])
        (dropped if verdict == "rejected" else items).append(it)
    return items, dropped, [f"source: {cands[0].relative_to(out_dir)}"]


# path, path:10, path:10-20, path:L10, path#L10-L20, path:10 (fn)
_PATH_LINE = re.compile(r"^(?P<file>[^\s:#]+?)(?:[:#]L?(?P<a>\d+)(?:-L?(?P<b>\d+))?)?(?:\s.*)?$")


def mantis(out_dir: Path, target_root: str) -> tuple[list[dict], list[dict], list[str]]:
    files = sorted(out_dir.glob("mantis/workspace/findings/*.json")) or sorted(out_dir.glob("**/workspace/findings/*.json"))
    if not files:
        return [], [], ["workspace/findings/*.json not found"]
    items, dropped, notes = [], [], []
    for fp in files:
        try:
            f = json.loads(fp.read_text())
        except json.JSONDecodeError:
            notes.append(f"broken JSON: {fp.name}")
            continue
        locs = []
        for cp in f.get("code_paths") or []:
            m = _PATH_LINE.match(str(cp).strip())
            if m:
                a = int(m["a"]) if m["a"] else None
                b = int(m["b"]) if m["b"] else a
                locs.append({"file": _rel(m["file"], target_root), "line": a, "end": b})
        first = locs[0] if locs else {}
        same = [x for x in locs if x["file"] == first.get("file") and x["line"]]
        lines = [min(x["line"] for x in same), max(x["end"] for x in same)] if same else None
        status = f.get("status")
        conf = {"VALID": "high", "PROVISIONALLY_VALID": "medium", "NEEDS_RESEARCH": "low"}.get(status, "low")
        if f.get("production_viability") == "NON_VIABLE":
            conf = "low"
        it = _item(first.get("file"), lines, None, f.get("cwe"),
                   " ".join(x for x in (f.get("title"), f.get("description")) if x),
                   _sev(f.get("priority") or f.get("severity")), conf,
                   source_id=f.get("id"), source_verdict=status,
                   locations=[{"file": x["file"], "line": x["line"]} for x in locs])
        (dropped if status in ("FALSE_POSITIVE", "DUPLICATE") else items).append(it)
    return items, dropped, notes


NORMALIZERS = {"native": native, "cloudflare": cloudflare, "mantis": mantis}


def normalize(kind: str, out_dir: Path, target_root: str) -> dict:
    items, dropped, notes = NORMALIZERS[kind](out_dir, target_root)
    return {"normalizer": kind, "findings": items, "dropped_by_methodology": dropped, "notes": notes}
