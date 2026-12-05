"""Silent-fix search: commits after vuln_commit with security words in the message that touch code.

gh api only; target code is neither downloaded nor executed. A human (or an agent) reviews candidates
and moves the relevant ones into known[] with source: silent-fix.
"""
from __future__ import annotations

import re

from .fetch import gh_json

WORDS = re.compile(r"\b(fix\w*|secur\w*|travers\w*|auth\w*|bypass\w*|inject\w*|xss|csrf|ssrf|escap\w*|"
                   r"saniti[sz]\w*|vuln\w*|cve|exploit\w*|permission\w*|privilege\w*|unauthori[sz]ed|idor|"
                   r"overflow|leak\w*|disclos\w*|redos|rce)\b", re.I)
SECURITY = re.compile(r"secur|travers|bypass|inject|xss|csrf|ssrf|escap|saniti|vuln|cve|exploit|privilege|"
                      r"unauthori|idor|overflow|leak|disclos|redos|rce|auth", re.I)
NON_CODE = re.compile(r"(^|/)(tests?|spec|docs?|\.github|examples?)/|\.(md|rst|txt|ya?ml|json|lock|toml|cfg|ini)$|"
                      r"(^|/)CHANGELOG", re.I)


def _exists(repo: str, path: str, ref: str) -> bool:
    import subprocess
    r = subprocess.run(["gh", "api", f"repos/{repo}/contents/{path}?ref={ref}", "--jq", ".type"],
                       capture_output=True, text=True)
    return r.returncode == 0


def candidates(target: dict, until: str | None = None, max_pages: int = 10) -> list[dict]:
    repo = target["repo"]
    base = gh_json(f"repos/{repo}/commits/{target['vuln_commit']}")
    since = base["commit"]["committer"]["date"]
    known = {c[:12] for k in target.get("known", []) for c in (k.get("fix_commits") or [])}
    subdirs = target.get("subdir") or []
    if isinstance(subdirs, str):
        subdirs = [subdirs]
    out = []
    for page in range(1, max_pages + 1):
        q = f"repos/{repo}/commits?since={since}&per_page=100&page={page}" + (f"&until={until}" if until else "")
        batch = gh_json(q)
        if not batch:
            break
        for c in batch:
            msg = c["commit"]["message"].split("\n")[0]
            if not WORDS.search(msg) or c["sha"][:12] in known:
                continue
            full = gh_json(f"repos/{repo}/commits/{c['sha']}")
            files = [f["filename"] for f in full.get("files", [])]
            code = [f for f in files if not NON_CODE.search(f)
                    and (not subdirs or any(f.startswith(s.rstrip("/") + "/") for s in subdirs))]
            if not code:
                continue
            present = [f for f in code[:6] if _exists(repo, f, target["vuln_commit"])]
            out.append({"present_at_vuln": present, "sha": c["sha"][:12], "date": c["commit"]["committer"]["date"][:10], "message": msg,
                        "strong": bool(SECURITY.search(msg)), "code_files": code[:8],
                        "parents": len(full.get("parents", []))})
    return out
