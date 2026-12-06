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


# --- SARIF (tool arms) -------------------------------------------------------------------------

_CWE_RE = re.compile(r"cwe[-_/ ]?0*(\d+)", re.I)
_LEVEL_SEV = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
_PRECISION_CONF = {"very-high": "high", "high": "high", "medium": "medium", "low": "low"}


def _sarif_path(uri: str | None, target_root: str) -> str | None:
    if not uri:
        return None
    from urllib.parse import unquote, urlparse
    u = urlparse(uri)
    p = unquote(u.path if u.scheme in ("file", "") else uri)
    if not p.startswith("/"):
        # relative to a tool root outside the target (psalm with a stub root): ../../target/x -> x
        import posixpath
        p = posixpath.normpath(p)
        while p.startswith("../"):
            p = p[3:]
        base = posixpath.basename(target_root.rstrip("/"))
        if uri.startswith("..") and p.startswith(base + "/"):
            p = p[len(base) + 1:]
    return _rel(p, target_root)


def _sarif_loc(loc: dict, target_root: str) -> dict | None:
    pl = (loc or {}).get("physicalLocation") or {}
    file = _sarif_path((pl.get("artifactLocation") or {}).get("uri"), target_root)
    if not file:
        return None
    reg = pl.get("region") or {}
    a = reg.get("startLine")
    b = reg.get("endLine") or a
    fn = next((l.get("fullyQualifiedName") or l.get("name") for l in (loc.get("logicalLocations") or [])
               if l.get("kind") in (None, "function", "member", "method")), None)
    return {"file": file, "line": a, "end": b, "function": fn}


def _sarif_cwe(rule: dict, result: dict, run: dict) -> str | None:
    texts = []
    for props in ((rule or {}).get("properties") or {}, result.get("properties") or {}):
        texts += [str(t) for t in props.get("tags") or []]
        texts += [str(t) for t in (props.get("cwe") or [])] if isinstance(props.get("cwe"), list) else [str(props.get("cwe") or "")]
    # gosec: relationships to the CWE taxonomy
    for rel in (rule or {}).get("relationships") or []:
        tgt = rel.get("target") or {}
        if ((tgt.get("toolComponent") or {}).get("name") or "").upper() == "CWE" and tgt.get("id"):
            texts.append(f"CWE-{tgt['id']}")
    for t in texts:
        m = _CWE_RE.search(t)
        if m:
            return f"CWE-{int(m.group(1))}"
    return None


def _sarif_sev(rule: dict, result: dict) -> str | None:
    props = (rule or {}).get("properties") or {}
    ss = props.get("security-severity") or (result.get("properties") or {}).get("security-severity")
    if ss is not None:
        try:
            x = float(ss)
            return "critical" if x >= 9 else "high" if x >= 7 else "medium" if x >= 4 else "low" if x > 0 else "info"
        except ValueError:
            pass
    level = result.get("level") or ((rule or {}).get("defaultConfiguration") or {}).get("level") or "warning"
    return _LEVEL_SEV.get(level)


def _sarif_conf(rule: dict, result: dict) -> str:
    for props in ((result.get("properties") or {}), ((rule or {}).get("properties") or {})):
        for k in ("confidence", "precision"):
            v = str(props.get(k) or "").lower()
            if v in _PRECISION_CONF:
                return _PRECISION_CONF[v]
    return "medium"


def _uniq_locs(locs: list[dict]) -> list[dict]:
    seen, out = set(), []
    for l in locs:
        k = (l["file"], l["line"])
        if k not in seen:
            seen.add(k)
            out.append({"file": l["file"], "line": l["line"]})
    return out


def sarif(out_dir: Path, target_root: str) -> tuple[list[dict], list[dict], list[str]]:
    """Every SARIF result becomes one finding: the primary location gives file/lines/function; further primary
    locations go to locations[]; code-flow steps and relatedLocations (e.g. CodeQL's taint sources) go to
    flow_locations[] and are not matched by stage 1. Suppressed results
    (SARIF suppressions, e.g. inline nosec) go to dropped[]. Nothing is filtered by severity."""
    files = sorted(out_dir.glob("**/*.sarif")) + sorted(out_dir.glob("**/*.sarif.json"))
    if not files:
        return [], [], ["no *.sarif output"]
    items, dropped, notes = [], [], []
    for fp in files:
        try:
            doc = json.loads(fp.read_text())
        except json.JSONDecodeError as e:
            notes.append(f"broken SARIF {fp.name}: {e}")
            continue
        notes.append(f"source: {fp.relative_to(out_dir)}")
        for run in doc.get("runs") or []:
            driver = (run.get("tool") or {}).get("driver") or {}
            rules = driver.get("rules") or []
            by_id = {r.get("id"): r for r in rules}
            for res in run.get("results") or []:
                idx = (res.get("rule") or {}).get("index", res.get("ruleIndex"))
                rule = rules[idx] if isinstance(idx, int) and 0 <= idx < len(rules) else by_id.get(res.get("ruleId"), {})
                rid = res.get("ruleId") or (rule or {}).get("id")
                locs = [l for l in (_sarif_loc(x, target_root) for x in res.get("locations") or []) if l]
                first = locs[0] if locs else {}
                flow = []
                for cf in res.get("codeFlows") or []:
                    for tf in cf.get("threadFlows") or []:
                        for st in tf.get("locations") or []:
                            l = _sarif_loc(st.get("location") or {}, target_root)
                            if l:
                                flow.append(l)
                flow += [l for l in (_sarif_loc(x, target_root) for x in res.get("relatedLocations") or []) if l]
                msg = ((res.get("message") or {}).get("text") or "").strip()
                desc = (((rule or {}).get("fullDescription") or {}).get("text")
                        or ((rule or {}).get("shortDescription") or {}).get("text") or "").strip()
                rid = re.sub(r"^work\.rules\.", "", str(rid or ""))  # semgrep prefixes rule ids with the config path
                if (rule or {}).get("name") and rule["name"] != rid:  # psalm: numeric id, readable name
                    rid = f"{rule['name']} ({rid})"
                mech = f"[{rid}] {msg or desc}"
                lines = [first["line"], first["end"]] if first.get("line") else None
                it = _item(first.get("file"), lines, first.get("function"), _sarif_cwe(rule, res, run), mech[:2000],
                           _sarif_sev(rule, res), _sarif_conf(rule, res), source_id=rid,
                           source_verdict="suppressed" if res.get("suppressions") else None,
                           locations=_uniq_locs(locs[1:]),
                           # taint-path steps and related locations (e.g. the taint source): kept for reference,
                           # not used by stage-1 matching (they are not where the tool claims the bug is)
                           flow_locations=_uniq_locs(flow))
                (dropped if res.get("suppressions") else items).append(it)
    return items, dropped, notes


NORMALIZERS = {"native": native, "cloudflare": cloudflare, "mantis": mantis, "sarif": sarif}


def normalize(kind: str, out_dir: Path, target_root: str) -> dict:
    items, dropped, notes = NORMALIZERS[kind](out_dir, target_root)
    return {"normalizer": kind, "findings": items, "dropped_by_methodology": dropped, "notes": notes}
