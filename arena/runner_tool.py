"""tool runner adapter: a classic static analyzer as an arm (DESIGN.md §2, "tool arm"). No LLM.

A tool arm (arms/<name>.yaml, kind: tool) names a Docker image, a command and, optionally, a rule pack
fetched at a pinned commit into vendor/ (never committed). Each run is one container, like an agent run:
- the target is mounted read-only at /work/target, output goes to /work/out, scratch to /work/scratch,
  the rule pack (if any) is mounted read-only at /work/rules;
- read-only rootfs, --cap-drop ALL, no-new-privileges, non-root, CPU/memory/pids limits;
- network: `--network none` by default. An arm that needs a vendor cloud (snyk) declares
  `egress_passthru`; it then gets a per-cell internal network whose only way out is its own egress proxy
  (a separate proxy container, so the agent runners' proxy is never reconfigured), tunnelling only those hosts.
- the tool's SARIF output is converted by the `sarif` normalizer (arena/normalize.py).
Cost is 0 tokens / $0; wall time is recorded. Tool version, image id, rule-pack commit and flags go to manifest.json.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

from . import docker_env, fetch
from . import runner_claude as rc

ENV_ALLOW = rc.ENV_ALLOW


def is_tool(arm: dict) -> bool:
    return arm.get("kind") == "tool"


def applies(arm: dict, target: dict) -> bool:
    langs = arm.get("languages")
    return not langs or target.get("language") in langs


def image(arm: dict) -> str:
    return arm["image"]


def rules_dir(arm: dict) -> Path | None:
    r = arm.get("rules")
    return fetch.vendor_skill(r) if r else None


def proxy_name(arm: dict) -> str:
    return f"arena-egress-{arm['name']}"


def proxy_runner(arm: dict) -> dict:
    """A runner-shaped dict for docker_env.ensure_proxy: no token swap, passthrough of the arm's hosts only."""
    return {"name": f"tool:{arm['name']}", "proxy_swaps_token": False,
            "docker": {"egress_allow": [], "egress_passthru": list(arm.get("egress_passthru") or [])}}


def _login_home(arm: dict) -> Path | None:
    if not arm.get("login_home"):
        return None
    p = Path(os.path.expanduser(arm["login_home"]))
    if not p.is_dir() or not any(p.iterdir()):
        raise rc.TokenMissing(f"no login for {arm['name']} in {p}: run {arm.get('login_script', 'the login script')} once")
    return p


def prepare_cell(cell_id: str, snapshot: Path, skills: list[tuple[str, Path]], mode: str) -> dict:
    if mode != "docker":
        raise SystemExit("tool arms run only with --isolation docker")
    paths = rc.prepare_cell(cell_id, snapshot, [], mode)
    (paths["cfg"] / "settings.json").write_text(json.dumps({"runner": "tool", "note": "no permission file"}) + "\n")
    return paths


def cleanup_cell(paths: dict):
    rc.cleanup_cell(paths)


def _vals(arm: dict, target: dict, runner: dict) -> dict:
    d = arm.get("docker") or runner.get("docker") or {}
    return {"target": "/work/target", "out": "/work/out", "scratch": "/work/scratch", "rules": "/work/rules",
            "language": target.get("language") or "", "cpus": str(d.get("cpus", 4))}


def _command(arm: dict, vals: dict) -> list[str]:
    return [str(x).format(**vals) for x in arm["command"]]


def docker_args(arm: dict, runner: dict, paths: dict, cell_id: str, img: str, network: str | None,
                rules: Path | None, login: bool, entrypoint: str) -> list[str]:
    d = {**(runner.get("docker") or {}), **(arm.get("docker") or {})}
    args = ["docker", "run", "--rm", "--name", f"arena-{cell_id}",
            "--network", network or "none",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "--read-only", "--tmpfs", f"/tmp:rw,exec,size={d.get('tmp_size', '4g')}",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--cpus", str(d.get("cpus", 4)), "--memory", str(d.get("memory", "6g")),
            "--pids-limit", str(d.get("pids", 2048)),
            "-v", f"{paths['target']}:/work/target:ro",
            "-v", f"{paths['out']}:/work/out",
            "-v", f"{paths['scratch']}:/work/scratch",
            "-w", "/work/scratch"]
    if arm.get("platform"):
        args += ["--platform", arm["platform"]]
    if rules:
        args += ["-v", f"{rules}:/work/rules:ro"]
    if login:  # per-run copy of the tool's login (the original is never mounted)
        args += ["-v", f"{paths['home']}:/home/agent", "-e", "HOME=/home/agent"]
    else:
        args += ["-e", "HOME=/tmp"]
    if network:
        proxy = f"http://{proxy_name(arm)}:3128"
        args += ["-e", f"HTTPS_PROXY={proxy}", "-e", f"https_proxy={proxy}",
                 "-e", f"HTTP_PROXY={proxy}", "-e", f"http_proxy={proxy}",
                 "-e", "NO_PROXY=localhost,127.0.0.1", "-e", "no_proxy=localhost,127.0.0.1"]
    for k, v in (arm.get("env") or {}).items():
        args += ["-e", f"{k}={v}"]
    return args + ["--entrypoint", entrypoint, img]


def tool_version(arm: dict, img: str) -> str | None:
    cmd = arm.get("version_cmd")
    if not cmd:
        return None
    args = ["docker", "run", "--rm", "--network", "none", "-e", "HOME=/tmp"]
    if arm.get("platform"):
        args += ["--platform", arm["platform"]]
    r = subprocess.run(args + ["--entrypoint", cmd[0], img] + cmd[1:], capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        return None
    out = (r.stdout.strip() or r.stderr.strip()).splitlines()
    return out[0].strip().removeprefix("Version: ") if out else None


def _persist_login(arm: dict, paths: dict, home: Path):
    """Copies back only the listed credential files (e.g. a refreshed OAuth token) if they are valid JSON."""
    for rel in arm.get("login_persist") or []:
        src, dst = paths["home"] / rel, home / rel
        try:
            if src.is_file() and not src.is_symlink() and src.read_bytes() != dst.read_bytes():
                json.loads(src.read_text())
                shutil.copyfile(src, dst)
        except (OSError, ValueError):
            pass


def run_cell(runner: dict, prompt: str | None, paths: dict, run_dir: Path, *, arm: dict, target: dict, model: str,
             expect_skills: list[str], max_budget: float | None, timeout_s: int, mode: str, cell_id: str,
             image: str | None, docker_ctx: dict | None = None) -> dict:
    assert mode == "docker"
    img = image or arm["image"]
    rules = rules_dir(arm)
    home = _login_home(arm)
    if home:
        shutil.rmtree(paths["home"], ignore_errors=True)
        shutil.copytree(home, paths["home"], symlinks=False)
    vals = _vals(arm, target, runner)
    cmd = _command(arm, vals)
    network = (docker_ctx or {}).get("network")
    full = docker_args(arm, runner, paths, cell_id, img, network, rules, bool(home), cmd[0]) + cmd[1:]
    env = {k: os.environ[k] for k in ENV_ALLOW if k in os.environ}
    if "DOCKER_HOST" in os.environ:
        env["DOCKER_HOST"] = os.environ["DOCKER_HOST"]
    env["HOME"] = os.path.expanduser("~")  # for the docker client only

    run_dir.mkdir(parents=True, exist_ok=True)
    info: dict = {"flags": full, "permissions": None, "init": None, "skill_check": None, "result": None,
                  "status": "running"}
    t0 = time.time()
    info["started"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    with open(run_dir / "tool.log", "w", encoding="utf-8") as out, open(run_dir / "stderr.log", "w", encoding="utf-8") as err:
        try:
            p = subprocess.run(full, env=env, stdout=out, stderr=err, stdin=subprocess.DEVNULL, timeout=timeout_s)
            code = p.returncode
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "kill", f"arena-{cell_id}"], capture_output=True)
            code = None
    info["wall_s"] = round(time.time() - t0, 1)
    info["exit_code"] = code
    if home:
        _persist_login(arm, paths, home)
    produced = any(paths["out"].glob("**/*.sarif"))
    if code is None:
        info["status"] = "timeout"
    elif code in (arm.get("ok_exit_codes") or [0]) and produced:
        info["status"] = "ok"
    else:
        info["status"] = "error"
    info["tool"] = {"name": arm.get("tool", arm["name"]), "version": tool_version(arm, img), "image": img,
                    "image_id": docker_env.image_id(img), "platform": arm.get("platform"),
                    "command": cmd, "network": "per-cell internal network + egress proxy "
                    f"({', '.join(arm.get('egress_passthru') or [])} tunnelled)" if network else "none",
                    "rules": ({**{k: v for k, v in arm["rules"].items()}, "mounted_at": "/work/rules"}
                              if arm.get("rules") else None),
                    "pins": arm.get("pins"), "license": arm.get("license")}
    return info


def usage_from(info: dict) -> dict:
    return {"source": "tool arm: no LLM, no tokens", "total_cost_usd": 0.0, "tokens": {}, "tokens_all": 0,
            "wall_s": info.get("wall_s"), "num_turns": None, "status": info.get("status"),
            "cost_source": "tool arm (0 by definition)"}


def info_from_transcript(path: Path, wall_s: float | None, status: str | None) -> dict:
    return {"wall_s": wall_s, "status": status, "transcript_usage": None}


def redact_run(runner: dict, root: Path, arm: dict | None = None) -> int:
    """For arms with a login: replaces any string value of the stored credential files found in run files."""
    if not arm or not arm.get("login_home"):
        return 0
    home = Path(os.path.expanduser(arm["login_home"]))
    secrets_: set[str] = set()

    def walk(v):
        if isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
        elif isinstance(v, str) and len(v) >= 20:
            secrets_.add(v)
            try:
                walk(json.loads(v))
            except ValueError:
                pass

    for rel in arm.get("login_persist") or []:
        try:
            walk(json.loads((home / rel).read_text()))
        except (OSError, ValueError):
            pass
    return sum(rc.redact(root, s) for s in secrets_)
