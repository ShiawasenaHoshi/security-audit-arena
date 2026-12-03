"""Скачивание снимков целей и скиллов по коммиту. Чужой код не исполняется: только tar.gz и распаковка."""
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

# Удаляются на любой глубине: метаданные VCS и файлы, которые могут подсказать ответ.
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
    """Безопасная распаковка: только обычные файлы и каталоги, без ссылок, без выхода за dest.
    keep — список подпапок (относительно корня репо), остальное отбрасывается."""
    n = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for m in tf.getmembers():
            parts = PurePosixPath(m.name).parts
            if len(parts) < 2:
                continue  # корневой каталог архива <repo>-<sha>/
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
            # симлинки, хардлинки, устройства пропускаются
    return n


def snapshot(target: dict, which: str = "vuln_commit") -> tuple[Path, str]:
    """Снимок цели в snapshots/<id>-<sha12>/. Возвращает (путь, полный sha)."""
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
    """Скилл из upstream по зафиксированному коммиту в vendor/<owner>-<repo>-<sha12>/."""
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


def fix_hunks(target: dict) -> dict[str, list[list[int]]]:
    """Диапазоны строк старой (уязвимой) версии, затронутые фиксом vuln_commit..fixed_commit.
    Кэшируется в snapshots/<id>-fix-hunks.json. Нужен для этапа 1 скоринга (в known[] строк нет)."""
    cache = SNAPSHOTS / f"{target['id']}-fix-hunks.json"
    if cache.exists():
        return json.loads(cache.read_text())
    cmp = gh_json(f"repos/{target['repo']}/compare/{target['vuln_commit']}...{target['fixed_commit']}")
    hunks: dict[str, list[list[int]]] = {}
    for f in cmp.get("files", []):
        ranges = []
        for line in (f.get("patch") or "").splitlines():
            if line.startswith("@@"):
                # @@ -a,b +c,d @@
                old = line.split()[1][1:]
                a, _, b = old.partition(",")
                start, count = int(a), int(b or 1)
                ranges.append([start, max(start, start + count - 1)])
        hunks[f["filename"]] = ranges
    SNAPSHOTS.mkdir(exist_ok=True)
    cache.write_text(json.dumps(hunks, indent=2))
    return hunks
