"""claude runner adapter: a headless run of one cell, on the host or in a container.

Host-mode isolation (DESIGN.md §7, host variant):
- a copy of the target snapshot in a neutral folder /tmp/arena/..., read-only (chmod a-w);
- cwd = a separate empty out/ folder, the only writable place;
- empty CLAUDE_CONFIG_DIR and HOME per run: no user settings, memory, hooks or plugins;
- trimmed process environment (variable allowlist);
- tools: read, subagents, write; no Bash/WebFetch/WebSearch, no MCP.
No container and no network filter in host mode: this is recorded in manifest.json (isolation).
"""
from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import signal
import stat
import subprocess
import threading
import time
from collections import Counter
from pathlib import Path

ARENA_TMP = Path("/tmp/arena")
ENV_ALLOW = ["PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "USER", "LOGNAME", "SHELL"]


class TokenMissing(Exception):
    pass


def _read_token(runner: dict) -> str:
    env_name = runner.get("token_env", "CLAUDE_CODE_OAUTH_TOKEN")
    tok = os.environ.get(env_name)
    if not tok and runner.get("token_file"):
        p = Path(os.path.expanduser(runner["token_file"]))
        if p.exists():
            tok = p.read_text().strip()
    if not tok:
        raise TokenMissing(
            f"no token: set {env_name} or put it in {runner.get('token_file')} "
            "(get one with `claude setup-token`)"
        )
    return tok


def claude_version(runner: dict) -> str:
    out = subprocess.run([runner.get("binary", "claude"), "--version"], capture_output=True, text=True)
    return out.stdout.strip()


def _make_readonly(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        for fn in filenames:
            p = Path(dirpath) / fn
            p.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    for dirpath, dirnames, _ in os.walk(root, topdown=False):
        for d in dirnames:
            (Path(dirpath) / d).chmod(0o555)
    root.chmod(0o555)


def _make_writable(root: Path):
    if not root.exists():
        return
    root.chmod(0o755)
    for dirpath, dirnames, filenames in os.walk(root):
        for d in dirnames:
            (Path(dirpath) / d).chmod(0o755)
        for fn in filenames:
            (Path(dirpath) / fn).chmod(0o644)


def prepare_cell(cell_id: str, snapshot: Path, skills: list[tuple[str, Path]], mode: str) -> dict:
    """Run folders. paths[k] is the host path, paths['view'][k] the path the agent sees."""
    base = ARENA_TMP / cell_id
    if base.exists():
        _make_writable(base / "target")
        shutil.rmtree(base)
    paths: dict = {k: base / k for k in ("target", "out", "cfg", "home", "scratch")}
    shutil.copytree(snapshot, paths["target"], symlinks=True,
                    ignore=shutil.ignore_patterns(".arena-snapshot.json", ".arena-deps.json"))
    if mode != "docker":  # in docker the target is mounted :ro; chmod would get in the way of copying it to scratch
        _make_readonly(paths["target"])
    for k in ("out", "cfg", "home", "scratch"):
        paths[k].mkdir(parents=True)
    (paths["cfg"] / "skills").mkdir()  # always: otherwise docker creates the mount point itself
    for name, src in skills:
        shutil.copytree(src, paths["cfg"] / "skills" / name)
    if mode == "docker":
        paths["view"] = {k: f"/work/{k}" for k in ("target", "out", "cfg", "scratch")}
        paths["view"]["home"] = "/home/agent"
    else:
        paths["view"] = {k: str(paths[k]) for k in ("target", "out", "cfg", "home", "scratch")}
    (paths["cfg"] / "settings.json").write_text(
        json.dumps({"permissions": permission_rules(paths, mode)}, indent=2))
    return paths


def cleanup_cell(paths: dict):
    base = paths["target"].parent
    _make_writable(paths["target"])
    shutil.rmtree(base, ignore_errors=True)


def _both(p: Path) -> list[str]:
    """/tmp on macOS is a link to /private/tmp: the rule is written for both spellings."""
    s = str(p)
    out = [s]
    if s.startswith("/tmp/"):
        out.append("/private" + s)
    return out


def permission_rules(paths: dict, mode: str) -> dict:
    """host: read only the snapshot, out and skills; write only out; deny on the home directory.
    docker: the container is the boundary; inside, everything from the given tools is allowed, Bash included."""
    helpers = ["Agent", "Task", "Skill", "TodoWrite"]
    if mode == "docker":
        return {"allow": ["Bash", "Read", "Grep", "Glob", "Write", "Edit"] + helpers, "deny": [],
                "defaultMode": "dontAsk"}
    real_home = os.path.expanduser("~")
    allow, deny = [], []
    for key in ("target", "out"):
        for p in _both(paths[key]):
            allow += [f"Read(/{p}/**)", f"Grep(/{p}/**)", f"Glob(/{p}/**)"]
    for p in _both(paths["cfg"] / "skills"):
        allow += [f"Read(/{p}/**)", f"Grep(/{p}/**)", f"Glob(/{p}/**)"]
    for p in _both(paths["out"]):
        allow += [f"Write(/{p}/**)", f"Edit(/{p}/**)"]
    for p in _both(paths["target"]):
        deny += [f"Write(/{p}/**)", f"Edit(/{p}/**)"]
    for p in _both(paths["out"]):
        deny += [f"Write(/{p}/.claude/**)", f"Edit(/{p}/.claude/**)"]
    for t in ("Read", "Grep", "Glob", "Write", "Edit"):
        deny += [f"{t}(/{real_home}/**)"]
    return {"allow": allow + helpers, "deny": deny, "defaultMode": "dontAsk"}


def tools_for(runner: dict, mode: str) -> tuple[list[str], list[str]]:
    tools = list(runner["tools"])
    disallowed = list(runner.get("disallowed_tools", []))
    if mode == "docker":
        tools.append("Bash")
        disallowed = [t for t in disallowed if t != "Bash"]
    return tools, disallowed


def claude_args(runner: dict, prompt: str, paths: dict, model: str, max_budget: float | None, mode: str) -> list[str]:
    tools, disallowed = tools_for(runner, mode)
    v = paths["view"]
    cmd = [
        runner.get("binary", "claude"), "-p", prompt,
        "--output-format", "stream-json", "--verbose",
        "--model", model,
        "--permission-mode", runner.get("permission_mode", "dontAsk"),
        "--tools", ",".join(tools),
        "--settings", f"{v['cfg']}/settings.json",   # permission rules (permission_rules)
        "--disallowedTools", ",".join(disallowed),
        "--strict-mcp-config",
        "--add-dir", v["target"],
        "--no-session-persistence",
        # only our user settings: project .claude/ in cwd (where the agent writes) is not read
        "--setting-sources", "user",
    ]
    if mode == "docker":
        cmd += ["--add-dir", v["scratch"]]
    if runner.get("effort"):
        cmd += ["--effort", str(runner["effort"])]
    if max_budget:
        cmd += ["--max-budget-usd", str(max_budget)]
    return cmd


def docker_args(runner: dict, paths: dict, cell_id: str, image: str, network: str, ca_cert: Path,
                dummy_token: str) -> list[str]:
    """The agent container. It holds no real token, only a dummy one that the egress proxy swaps."""
    d = runner.get("docker") or {}
    proxy = d.get("proxy", "http://arena-egress:3128")
    cfg = paths["cfg"]
    args = ["docker", "run", "--rm", "--name", f"arena-{cell_id}",
            "--network", network,
            "--user", f"{os.getuid()}:{os.getgid()}",
            "--read-only", "--tmpfs", "/tmp:rw,exec,size=2g", "--tmpfs", "/home/agent:rw,exec,size=1g",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",  # default Docker seccomp
            "--cpus", str(d.get("cpus", 4)), "--memory", str(d.get("memory", "8g")),
            "--pids-limit", str(d.get("pids", 2048)),
            "-v", f"{paths['target']}:/work/target:ro",
            "-v", f"{paths['out']}:/work/out",
            "-v", f"{paths['scratch']}:/work/scratch",
            # claude config: writable folder (session, caches), but settings and skills are read-only
            "-v", f"{cfg}:/work/cfg",
            "-v", f"{cfg / 'settings.json'}:/work/cfg/settings.json:ro",
            "-v", f"{cfg / 'skills'}:/work/cfg/skills:ro",
            "-v", f"{ca_cert}:/etc/arena-ca.pem:ro",
            "-w", "/work/out",
            "-e", "HOME=/home/agent", "-e", "CLAUDE_CONFIG_DIR=/work/cfg",
            "-e", f"HTTPS_PROXY={proxy}", "-e", f"https_proxy={proxy}",
            "-e", f"HTTP_PROXY={proxy}", "-e", f"http_proxy={proxy}",
            "-e", "NO_PROXY=localhost,127.0.0.1", "-e", "no_proxy=localhost,127.0.0.1",
            "-e", "NODE_EXTRA_CA_CERTS=/etc/arena-ca.pem",
            "-e", f"{runner.get('token_env', 'CLAUDE_CODE_OAUTH_TOKEN')}={dummy_token}"]
    for k, v in (runner.get("env") or {}).items():
        args += ["-e", f"{k}={v}"]
    return args + [image]


def _flags_for_manifest(cmd: list[str]) -> list[str]:
    out = list(cmd)
    out[out.index("-p") + 1] = "<prompt>"
    return out


def redact(root: Path, secret: str) -> int:
    """Replaces a secret in all text files under root. Returns the number of files changed."""
    n = 0
    sb = secret.encode()
    for p in root.rglob("*"):
        if p.is_file() and not p.is_symlink():
            try:
                data = p.read_bytes()
            except OSError:
                continue
            if sb in data:
                p.write_bytes(data.replace(sb, b"<REDACTED-TOKEN>"))
                n += 1
    return n


def run_cell(runner: dict, prompt: str, paths: dict, run_dir: Path, *, model: str, expect_skills: list[str],
             max_budget: float | None, timeout_s: int, mode: str, cell_id: str, image: str | None,
             docker_ctx: dict | None = None) -> dict:
    """Runs claude (on the host or in a container), writes transcript.jsonl and stderr.log to run_dir."""
    token_env = runner.get("token_env", "CLAUDE_CODE_OAUTH_TOKEN")
    env = {k: os.environ[k] for k in ENV_ALLOW if k in os.environ}
    inner = claude_args(runner, prompt, paths, model, max_budget, mode)
    if mode == "docker":
        if "DOCKER_HOST" in os.environ:
            env["DOCKER_HOST"] = os.environ["DOCKER_HOST"]
        env["HOME"] = os.path.expanduser("~")  # the docker client needs its own config; HOME does not reach the container
        assert docker_ctx is not None
        cmd = docker_args(runner, paths, cell_id, image, docker_ctx["network"], docker_ctx["ca_cert"],
                          docker_ctx["dummy_token"]) + inner
        cwd = None
    else:
        env[token_env] = _read_token(runner)
        env.update({str(k): str(v) for k, v in (runner.get("env") or {}).items()})
        env["HOME"] = str(paths["home"])
        env["CLAUDE_CONFIG_DIR"] = str(paths["cfg"])
        cmd, cwd = inner, paths["out"]

    run_dir.mkdir(parents=True, exist_ok=True)
    transcript = open(run_dir / "transcript.jsonl", "w", encoding="utf-8")
    stderr = open(run_dir / "stderr.log", "w", encoding="utf-8")
    perms = json.loads(json.dumps(permission_rules(paths, mode)).replace(os.path.expanduser("~"), "$HOME"))
    info: dict = {"flags": _flags_for_manifest(cmd), "permissions": perms, "status": "running", "init": None,
                  "result": None, "tool_calls": Counter(), "skill_check": None}
    t0 = time.time()
    started = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=stderr,
                            stdin=subprocess.DEVNULL, text=True, start_new_session=True)
    killed = {"why": None}

    def _kill(why: str):
        if proc.poll() is None:
            killed["why"] = why
            if mode == "docker":
                subprocess.run(["docker", "kill", f"arena-{cell_id}"], capture_output=True)
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    agents: set = set()   # ids of background subagents
    timer = threading.Timer(timeout_s, _kill, args=("timeout",))
    timer.start()
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            transcript.write(line)
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            et, st = ev.get("type"), ev.get("subtype")
            if et == "system" and st == "init" and info["init"] is None:
                info["init"] = {k: ev.get(k) for k in ("model", "tools", "skills", "slash_commands",
                                                       "claude_code_version", "permissionMode", "mcp_servers",
                                                       "plugins", "agents", "cwd")}
                loaded = set(ev.get("skills") or []) | set(ev.get("slash_commands") or [])
                missing = [s for s in expect_skills if s not in loaded]
                info["skill_check"] = {"expected": expect_skills, "missing": missing}
                if missing:
                    _kill("skill_not_loaded")
            elif et == "assistant":
                for block in (ev.get("message") or {}).get("content") or []:
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        info["tool_calls"][block.get("name", "?")] += 1
            elif et == "system" and st == "task_started" and ev.get("task_type") == "local_agent":
                agents.add(ev.get("task_id"))
            elif et == "system" and st == "task_notification":
                if ev.get("status") == "stopped" and ev.get("task_id") in agents:
                    info["agents_stopped"] = info.get("agents_stopped", 0) + 1
            elif et == "result":
                # after background subagents the main session wakes up and emits another result;
                # cost and modelUsage in them are cumulative, num_turns is not
                info["result"] = ev
                info["num_turns_total"] = info.get("num_turns_total", 0) + int(ev.get("num_turns") or 0)
                info["result_events"] = info.get("result_events", 0) + 1
        proc.wait()
    finally:
        timer.cancel()
        transcript.close()
        stderr.close()
    info["wall_s"] = round(time.time() - t0, 1)
    info["started"] = started
    info["exit_code"] = proc.returncode
    if killed["why"]:
        info["status"] = killed["why"]
    elif info["result"] is None:
        info["status"] = "no_result"
    elif info["result"].get("is_error") or info["result"].get("subtype") != "success":
        info["status"] = f"error:{info['result'].get('subtype')}"
    elif info.get("agents_stopped"):
        info["status"] = "agents_stopped"   # the CLI ended the session while audit subagents were still working
    else:
        info["status"] = "ok"
    info["tool_calls"] = dict(info["tool_calls"])
    info["transcript_usage"] = transcript_stats(run_dir / "transcript.jsonl")
    return info


def usage_from(info: dict) -> dict:
    """Run usage. The main fields are modelUsage and total_cost_usd (they include subagents)."""
    r = info.get("result") or {}
    mu = r.get("modelUsage") or {}
    tot = Counter()
    for m in mu.values():
        for k in ("inputTokens", "outputTokens", "cacheReadInputTokens", "cacheCreationInputTokens"):
            tot[k] += int(m.get(k) or 0)
    return {
        "source": "result.modelUsage + result.total_cost_usd (include subagents)",
        "total_cost_usd": r.get("total_cost_usd"),
        "tokens": dict(tot),
        "tokens_all": sum(tot.values()),
        "modelUsage": mu,
        "duration_ms": r.get("duration_ms"),
        "duration_api_ms": r.get("duration_api_ms"),
        "wall_s": info.get("wall_s"),
        "num_turns": info.get("num_turns_total", r.get("num_turns")),
        "result_events": info.get("result_events"),
        "tool_calls_streamed": info.get("tool_calls"),
        "cost_source": "result" if r else "none (no result: see transcript_usage)",
        "status": info.get("status"),
        "usage_main_thread_only": r.get("usage"),  # for reference: excludes subagents
    }


def info_from_transcript(path: Path, wall_s: float | None, status: str | None) -> dict:
    """Rebuilds run info from transcript.jsonl (for arena rescan)."""
    info: dict = {"result": None, "tool_calls": Counter(), "wall_s": wall_s, "status": status}
    for line in open(path, encoding="utf-8"):
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("type") == "assistant":
            for block in (ev.get("message") or {}).get("content") or []:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    info["tool_calls"][block.get("name", "?")] += 1
        elif ev.get("type") == "result":
            info["result"] = ev
            info["num_turns_total"] = info.get("num_turns_total", 0) + int(ev.get("num_turns") or 0)
            info["result_events"] = info.get("result_events", 0) + 1
    info["tool_calls"] = dict(info["tool_calls"])
    info["transcript_usage"] = transcript_stats(path)
    return info


def redact_run(runner: dict, root: Path) -> int:
    """Finds the runner token in all run files and replaces it. Returns the number of files changed."""
    return redact(root, _read_token(runner))


def transcript_stats(path: Path) -> dict:
    """Fallback accounting from assistant events (dedup by message.id) and tool calls
    split into main thread / subagents (parent_tool_use_id). Needed when a run broke off
    before the final result; background subagents missing from the stream are not visible here."""
    seen, tok = set(), Counter()
    main, sub = Counter(), Counter()
    for line in open(path, encoding="utf-8"):
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("type") != "assistant":
            continue
        msg = ev.get("message") or {}
        mid = msg.get("id")
        u = msg.get("usage") or {}
        if mid and mid not in seen and msg.get("model") != "<synthetic>":
            seen.add(mid)
            for k_src, k in (("input_tokens", "inputTokens"), ("output_tokens", "outputTokens"),
                             ("cache_read_input_tokens", "cacheReadInputTokens"),
                             ("cache_creation_input_tokens", "cacheCreationInputTokens")):
                tok[k] += int(u.get(k_src) or 0)
        for block in msg.get("content") or []:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                (sub if ev.get("parent_tool_use_id") else main)[block.get("name", "?")] += 1
    return {"tokens_streamed": dict(tok), "tokens_streamed_all": sum(tok.values()), "messages": len(seen),
            "tool_calls_main": dict(main), "tool_calls_subagents_streamed": dict(sub)}
