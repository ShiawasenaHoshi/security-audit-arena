"""cursor runner adapter: a headless cursor-agent run of one cell, docker mode only.

Differences from the claude runner (recorded in manifest.json):
- Auth is a Cursor subscription login made once with scripts/cursor_login.sh into `login_home`
  (outside the repo). Each run gets its own copy of that folder as HOME, so a run cannot alter the
  original. The login is therefore inside the container; the egress proxy only tunnels Cursor's hosts
  and denies everything else (it cannot swap cursor-agent's credentials the way it does for claude).
- Skills are installed as personal skills in HOME/.cursor/skills (read-only mount). cursor-agent's
  init event does not list skills, so loading is not verified automatically; see `skill_check`.
- Usage comes from the result event (`usage`: input, output, cache read/write, reasoning tokens).
  cursor-agent reports no cost, so total_cost_usd is null.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import signal
import subprocess
import threading
import time
from collections import Counter
from pathlib import Path

from . import runner_claude as rc

ENV_ALLOW = rc.ENV_ALLOW


def _login_home(runner: dict) -> Path:
    p = Path(os.path.expanduser(runner.get("login_home", "~/.config/security-audit-arena/cursor-home")))
    if not p.is_dir() or not any(p.iterdir()):
        raise rc.TokenMissing(f"no Cursor login in {p}: run scripts/cursor_login.sh once")
    return p


def prepare_cell(cell_id: str, snapshot: Path, skills: list[tuple[str, Path]], mode: str) -> dict:
    if mode != "docker":
        raise SystemExit("the cursor runner supports only --isolation docker")
    paths = rc.prepare_cell(cell_id, snapshot, skills, mode)
    # settings.json is claude-specific; keep a neutral file so the integrity hash still has something to check
    (paths["cfg"] / "settings.json").write_text(json.dumps({"runner": "cursor", "note": "no permission file"}) + "\n")
    return paths


def cleanup_cell(paths: dict):
    rc.cleanup_cell(paths)


def _copy_login(runner: dict, paths: dict):
    home = paths["home"]
    shutil.rmtree(home, ignore_errors=True)
    shutil.copytree(_login_home(runner), home, symlinks=False,
                    ignore=shutil.ignore_patterns("worktrees", "chats", "projects", "skills"))
    (home / ".cursor" / "skills").mkdir(parents=True, exist_ok=True)  # mount point


def cursor_args(runner: dict, prompt: str, model: str) -> list[str]:
    return [runner.get("binary", "cursor-agent"), "-p", "--output-format", "stream-json",
            "--model", model, "--force", "--trust", "--sandbox", "disabled",
            "--workspace", "/work/out", "--add-dir", "/work/target", "--add-dir", "/work/scratch",
            prompt]


def docker_args(runner: dict, paths: dict, cell_id: str, image: str, network: str) -> list[str]:
    d = runner.get("docker") or {}
    proxy = d.get("proxy", "http://arena-egress:3128")
    cfg = paths["cfg"]
    args = ["docker", "run", "--rm", "--name", f"arena-{cell_id}",
            "--network", network,
            "--user", f"{os.getuid()}:{os.getgid()}",
            "--read-only", "--tmpfs", "/tmp:rw,exec,size=2g",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--cpus", str(d.get("cpus", 4)), "--memory", str(d.get("memory", "8g")),
            "--pids-limit", str(d.get("pids", 2048)),
            "-v", f"{paths['target']}:/work/target:ro",
            "-v", f"{paths['out']}:/work/out",
            "-v", f"{paths['scratch']}:/work/scratch",
            # per-run copy of the login as HOME; the methodology's skills are read-only inside it
            "-v", f"{paths['home']}:/home/agent",
            "-v", f"{cfg / 'skills'}:/home/agent/.cursor/skills:ro",
            "-v", f"{cfg / 'settings.json'}:/work/cfg/settings.json:ro",
            "-w", "/work/out",
            "-e", "HOME=/home/agent",
            "-e", f"HTTPS_PROXY={proxy}", "-e", f"https_proxy={proxy}",
            "-e", f"HTTP_PROXY={proxy}", "-e", f"http_proxy={proxy}",
            "-e", "NO_PROXY=localhost,127.0.0.1", "-e", "no_proxy=localhost,127.0.0.1",
            "-e", "NO_OPEN_BROWSER=1"]
    for k, v in (runner.get("env") or {}).items():
        args += ["-e", f"{k}={v}"]
    return args + [image]


def _tool_name(ev: dict) -> str:
    tc = ev.get("tool_call") or {}
    if isinstance(tc, dict):
        for k in tc:
            if k.endswith("ToolCall"):
                return k[: -len("ToolCall")]
    return "?"


def _flags_for_manifest(cmd: list[str]) -> list[str]:
    return cmd[:-1] + ["<prompt>"]


def run_cell(runner: dict, prompt: str, paths: dict, run_dir: Path, *, model: str, expect_skills: list[str],
             max_budget: float | None, timeout_s: int, mode: str, cell_id: str, image: str | None,
             docker_ctx: dict | None = None) -> dict:
    assert mode == "docker" and docker_ctx is not None
    _copy_login(runner, paths)
    env = {k: os.environ[k] for k in ENV_ALLOW if k in os.environ}
    if "DOCKER_HOST" in os.environ:
        env["DOCKER_HOST"] = os.environ["DOCKER_HOST"]
    env["HOME"] = os.path.expanduser("~")  # for the docker client only
    cmd = docker_args(runner, paths, cell_id, image, docker_ctx["network"]) + cursor_args(runner, prompt, model)

    run_dir.mkdir(parents=True, exist_ok=True)
    transcript = open(run_dir / "transcript.jsonl", "w", encoding="utf-8")
    stderr = open(run_dir / "stderr.log", "w", encoding="utf-8")
    info: dict = {"flags": _flags_for_manifest(cmd), "permissions": {"mode": "--force inside the container"},
                  "status": "running", "init": None, "result": None, "tool_calls": Counter(),
                  "skill_check": {"expected": expect_skills, "missing": [],
                                  "note": "cursor-agent init does not list skills; installed in ~/.cursor/skills, "
                                          "use of the skill is checked in the transcript"}}
    t0 = time.time()
    started = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=stderr,
                            stdin=subprocess.DEVNULL, text=True, start_new_session=True)
    killed = {"why": None}

    def _kill(why: str):
        if proc.poll() is None:
            killed["why"] = why
            subprocess.run(["docker", "kill", f"arena-{cell_id}"], capture_output=True)
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    timer = threading.Timer(timeout_s, _kill, args=("timeout",))
    timer.start()
    skill_seen = set()
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                transcript.write(line)
                continue
            if ev.get("type") == "thinking" and ev.get("subtype") == "delta":
                continue  # token-by-token reasoning stream: too large to keep, not needed for scoring
            transcript.write(line)
            et, st = ev.get("type"), ev.get("subtype")
            if et == "system" and st == "init" and info["init"] is None:
                info["init"] = {k: ev.get(k) for k in ("model", "apiKeySource", "permissionMode", "cwd")}
            elif et == "tool_call" and st == "started":
                info["tool_calls"][_tool_name(ev)] += 1
                blob = json.dumps(ev.get("tool_call"))
                for s in expect_skills:
                    if f"skills/{s}/" in blob or f'"{s}"' in blob:
                        skill_seen.add(s)
            elif et == "result":
                info["result"] = ev
        proc.wait()
    finally:
        timer.cancel()
        transcript.close()
        stderr.close()
    info["skill_check"]["used_in_transcript"] = sorted(skill_seen)
    info["skill_check"]["not_used"] = [s for s in expect_skills if s not in skill_seen]
    info["wall_s"] = round(time.time() - t0, 1)
    info["started"] = started
    info["exit_code"] = proc.returncode
    r = info["result"]
    if killed["why"]:
        info["status"] = killed["why"]
    elif r is None:
        info["status"] = "no_result"
    elif r.get("is_error") or r.get("subtype") != "success":
        info["status"] = f"error:{r.get('subtype')}"
    else:
        info["status"] = "ok"
    info["tool_calls"] = dict(info["tool_calls"])
    info["transcript_usage"] = {"tool_calls_main": info["tool_calls"]}
    return info


def usage_from(info: dict) -> dict:
    r = info.get("result") or {}
    u = r.get("usage") or {}
    tok = {"inputTokens": int(u.get("inputTokens") or 0), "outputTokens": int(u.get("outputTokens") or 0),
           "cacheReadInputTokens": int(u.get("cacheReadTokens") or 0),
           "cacheCreationInputTokens": int(u.get("cacheWriteTokens") or 0)}
    return {
        "source": "result.usage (cursor-agent; whether subagent usage is included is not documented)",
        "total_cost_usd": None,
        "tokens": tok,
        "tokens_all": sum(tok.values()),
        "reasoning_tokens": int(u.get("reasoningTokens") or 0),
        "raw_usage": u,
        "duration_ms": r.get("duration_ms"),
        "duration_api_ms": r.get("duration_api_ms"),
        "wall_s": info.get("wall_s"),
        "num_turns": None,
        "tool_calls_streamed": info.get("tool_calls"),
        "cost_source": "none (cursor-agent reports no cost)",
        "status": info.get("status"),
    }


def info_from_transcript(path: Path, wall_s: float | None, status: str | None) -> dict:
    info: dict = {"result": None, "tool_calls": Counter(), "wall_s": wall_s, "status": status}
    for line in open(path, encoding="utf-8"):
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("type") == "tool_call" and ev.get("subtype") == "started":
            info["tool_calls"][_tool_name(ev)] += 1
        elif ev.get("type") == "result":
            info["result"] = ev
    info["tool_calls"] = dict(info["tool_calls"])
    info["transcript_usage"] = {"tool_calls_main": info["tool_calls"]}
    return info


def redact_run(runner: dict, root: Path) -> int:
    """The login copy never leaves the run's HOME (not collected into runs/); nothing to redact by value."""
    return 0
