"""Downloading target snapshots and skills at a pinned commit. No third-party code is executed: tar.gz and extraction only."""
from __future__ import annotations

import fnmatch
import io
import json
import shutil
import subprocess
import tarfile
import urllib.request
from pathlib import Path, PurePosixPath

from .config import ROOT

SNAPSHOTS = ROOT / "snapshots"
VENDOR = ROOT / "vendor"

# Removed at any depth: VCS metadata and files that could hint at the answer.
EXCLUDE_DIRS = {".git", ".hg", ".svn"}
EXCLUDE_FILES = ["CHANGELOG*", "SECURITY.md", "SECURITY.MD", "security.md"]


def gh_json(path: str):
    out = subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def resolve_sha(repo: str, ref: str) -> str:
    return gh_json(f"repos/{repo}/commits/{ref}")["sha"]


def _download(repo: str, sha: str) -> bytes:
    url = f"https://codeload.github.com/{repo}/tar.gz/{sha}"
    req = urllib.request.Request(url, headers={"User-Agent": "security-audit-arena"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return r.read()


def _excluded(rel: PurePosixPath) -> bool:
    if any(p in EXCLUDE_DIRS for p in rel.parts):
        return True
    return any(fnmatch.fnmatch(rel.name, pat) for pat in EXCLUDE_FILES)


def _extract(data: bytes, dest: Path, keep: list[str] | None) -> int:
    """Safe extraction: regular files and directories only, no links, nothing outside dest.
    keep: list of subfolders (relative to the repo root); everything else is dropped."""
    n = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for m in tf.getmembers():
            parts = PurePosixPath(m.name).parts
            if len(parts) < 2:
                continue  # the archive's root folder <repo>-<sha>/
            rel = PurePosixPath(*parts[1:])
            if rel.is_absolute() or ".." in rel.parts:
                continue
            if keep and not any(rel == PurePosixPath(k) or PurePosixPath(k) in rel.parents for k in keep):
                continue
            if _excluded(rel):
                continue
            target = dest.joinpath(*rel.parts)
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif m.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                f = tf.extractfile(m)
                assert f is not None
                with open(target, "wb") as out:
                    shutil.copyfileobj(f, out)
                n += 1
            # symlinks, hard links and devices are skipped
    return n


def snapshot(target: dict, which: str = "vuln_commit") -> tuple[Path, str]:
    """Target snapshot in snapshots/<id>-<sha12>/. Returns (path, full sha)."""
    sha = resolve_sha(target["repo"], target[which])
    dest = SNAPSHOTS / f"{target['id']}-{sha[:12]}"
    marker = dest / ".arena-snapshot.json"
    if marker.exists():
        return dest, sha
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    subdir = target.get("subdir")
    if isinstance(subdir, str):
        subdir = [subdir]
    n = _extract(_download(target["repo"], sha), dest, subdir)
    marker.write_text(json.dumps({"repo": target["repo"], "commit": sha, "subdir": subdir, "files": n}, indent=2))
    return dest, sha


def vendor_skill(src: dict) -> Path:
    """A skill from upstream at a pinned commit in vendor/<owner>-<repo>-<sha12>/."""
    repo, sha = src["source"], src["commit"]
    dest = VENDOR / f"{repo.replace('/', '-')}-{sha[:12]}"
    marker = dest / ".arena-vendor.json"
    if not marker.exists():
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        keep = list(src.get("paths", [])) + list(src.get("extra_files", []))
        n = _extract(_download(repo, sha), dest, keep or None)
        marker.write_text(json.dumps({"repo": repo, "commit": sha, "files": n}, indent=2))
    return dest


def _old_ranges(patch: str) -> list[list[int]]:
    ranges = []
    for line in (patch or "").splitlines():
        if line.startswith("@@"):
            old = line.split()[1][1:]  # @@ -a,b +c,d @@
            a, _, b = old.partition(",")
            start, count = int(a), int(b or 1)
            ranges.append([start, max(start, start + count - 1)])
    return ranges


def fix_hunks(target: dict) -> dict[str, dict[str, list[list[int]]]]:
    """For each GHSA in known[]: {file: line ranges of the old version} touched by its fix commits
    (fix_commits; diff against the first parent). Without fix_commits: diff vuln_commit..fixed_commit.
    Cache: snapshots/<id>-<vuln12>-fix-hunks.json (the key includes vuln_commit and the commit list)."""
    key = {k["ghsa"]: list(k.get("fix_commits") or []) for k in target.get("known", [])}
    cache = SNAPSHOTS / f"{target['id']}-{str(target['vuln_commit'])[:12]}-fix-hunks.json"
    if cache.exists():
        data = json.loads(cache.read_text())
        if data.get("key") == key:
            return data["hunks"]
    repo, out = target["repo"], {}
    for ghsa, commits in key.items():
        files: dict[str, list[list[int]]] = {}
        if commits:
            for c in commits:
                cm = gh_json(f"repos/{repo}/commits/{c}")
                if len(cm.get("files", [])) >= 300:
                    print(f"[warn] {ghsa}: commit {c} touches >=300 files, the diff may be incomplete")
                for f in cm.get("files", []):
                    files.setdefault(f["filename"], []).extend(_old_ranges(f.get("patch")))
        else:
            cmp = gh_json(f"repos/{repo}/compare/{target['vuln_commit']}...{target['fixed_commit']}")
            for f in cmp.get("files", []):
                files.setdefault(f["filename"], []).extend(_old_ranges(f.get("patch")))
        out[ghsa] = files
    SNAPSHOTS.mkdir(exist_ok=True)
    cache.write_text(json.dumps({"key": key, "hunks": out}, indent=2))
    return out
