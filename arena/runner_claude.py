"""Адаптер раннера claude: headless-прогон одной ячейки на хосте с изоляцией «по-бедному».

Изоляция (DESIGN.md §7, вариант host):
- копия снимка цели в нейтральной папке /tmp/arena/..., права только на чтение (chmod a-w);
- cwd = отдельная пустая папка out/, запись только туда;
- пустой CLAUDE_CONFIG_DIR и HOME на прогон: без пользовательских настроек, памяти, хуков, плагинов;
- урезанное окружение процесса (allowlist переменных);
- инструменты: только чтение, помощники, запись; без Bash/WebFetch/WebSearch, без MCP.
Контейнера и сетевого фильтра нет: это записывается в manifest.json (isolation).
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
            f"нет токена: задайте {env_name} или положите его в {runner.get('token_file')} "
            "(получить: `claude setup-token`)"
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


def prepare_cell(cell_id: str, snapshot: Path, skills: list[tuple[str, Path]]) -> dict[str, Path]:
    base = ARENA_TMP / cell_id
    if base.exists():
        _make_writable(base / "target")
        shutil.rmtree(base)
    paths = {k: base / k for k in ("target", "out", "cfg", "home")}
    shutil.copytree(snapshot, paths["target"], ignore=shutil.ignore_patterns(".arena-snapshot.json"))
    _make_readonly(paths["target"])
    for k in ("out", "cfg", "home"):
        paths[k].mkdir(parents=True)
    for name, src in skills:
        shutil.copytree(src, paths["cfg"] / "skills" / name)
    (paths["cfg"] / "settings.json").write_text(json.dumps({"permissions": permission_rules(paths)}, indent=2))
    return paths


def cleanup_cell(paths: dict[str, Path]):
    base = paths["target"].parent
    _make_writable(paths["target"])
    shutil.rmtree(base, ignore_errors=True)


def _both(p: Path) -> list[str]:
    """/tmp на macOS — ссылка на /private/tmp: правило пишется для обоих написаний."""
    s = str(p)
    out = [s]
    if s.startswith("/tmp/"):
        out.append("/private" + s)
    return out


def permission_rules(paths: dict[str, Path]) -> dict:
    """Чтение — только снимок, out и скиллы прогона; запись — только out.
    Всё прочее в режиме dontAsk запрещено (нет правила allow), плюс явные deny на домашний
    каталог пользователя (HOME процесса claude подменён, поэтому путь берётся абсолютный)."""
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
    for t in ("Read", "Grep", "Glob", "Write", "Edit"):
        deny += [f"{t}(/{real_home}/**)"]
    allow += ["Agent", "Task", "Skill", "TodoWrite"]
    return {"allow": allow, "deny": deny, "defaultMode": "dontAsk"}


def build_command(runner: dict, prompt: str, paths: dict[str, Path], model: str, max_budget: float | None) -> list[str]:
    tools = runner["tools"]
    cmd = [
        runner.get("binary", "claude"), "-p", prompt,
        "--output-format", "stream-json", "--verbose",
        "--model", model,
        "--permission-mode", runner.get("permission_mode", "dontAsk"),
        "--tools", ",".join(tools),
        # чтение снимка и запись только в cwd (out/)
        # правила по путям лежат в CLAUDE_CONFIG_DIR/settings.json (permission_rules)
        "--settings", str(paths["cfg"] / "settings.json"),
        "--disallowedTools", ",".join(runner.get("disallowed_tools", [])),
        "--strict-mcp-config",
        "--add-dir", str(paths["target"]),
        "--no-session-persistence",
    ]
    if runner.get("effort"):
        cmd += ["--effort", str(runner["effort"])]
    if max_budget:
        cmd += ["--max-budget-usd", str(max_budget)]
    return cmd


def _flags_for_manifest(cmd: list[str]) -> list[str]:
    out = list(cmd)
    out[2] = "<prompt>"
    return out


def run_cell(runner: dict, prompt: str, paths: dict[str, Path], run_dir: Path, *, model: str,
             expect_skills: list[str], max_budget: float | None, timeout_s: int) -> dict:
    """Запускает claude, пишет transcript.jsonl и stderr.log в run_dir. Возвращает сведения о прогоне."""
    token = _read_token(runner)
    env = {k: os.environ[k] for k in ENV_ALLOW if k in os.environ}
    env.update({str(k): str(v) for k, v in (runner.get("env") or {}).items()})
    env["HOME"] = str(paths["home"])
    env["CLAUDE_CONFIG_DIR"] = str(paths["cfg"])
    env[runner.get("token_env", "CLAUDE_CODE_OAUTH_TOKEN")] = token

    cmd = build_command(runner, prompt, paths, model, max_budget)
    run_dir.mkdir(parents=True, exist_ok=True)
    transcript = open(run_dir / "transcript.jsonl", "w", encoding="utf-8")
    stderr = open(run_dir / "stderr.log", "w", encoding="utf-8")

    info: dict = {"flags": _flags_for_manifest(cmd), "permissions": json.loads(json.dumps(permission_rules(paths)).replace(os.path.expanduser("~"), "$HOME")), "status": "running", "init": None, "result": None,
                  "tool_calls": Counter(), "skill_check": None}
    t0 = time.time()
    started = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    proc = subprocess.Popen(cmd, cwd=paths["out"], env=env, stdout=subprocess.PIPE, stderr=stderr,
                            stdin=subprocess.DEVNULL, text=True, start_new_session=True)
    killed = {"why": None}

    def _kill(why: str):
        if proc.poll() is None:
            killed["why"] = why
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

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
            elif et == "result":
                # после фоновых сабагентов главная сессия просыпается и выдаёт ещё один result;
                # стоимость и modelUsage в них накопительные, num_turns — нет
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
    else:
        info["status"] = "ok"
    info["tool_calls"] = dict(info["tool_calls"])
    return info


def usage_from(info: dict) -> dict:
    """Расход прогона. Главные поля — modelUsage и total_cost_usd (включают сабагентов)."""
    r = info.get("result") or {}
    mu = r.get("modelUsage") or {}
    tot = Counter()
    for m in mu.values():
        for k in ("inputTokens", "outputTokens", "cacheReadInputTokens", "cacheCreationInputTokens"):
            tot[k] += int(m.get(k) or 0)
    return {
        "source": "result.modelUsage + result.total_cost_usd (включают сабагентов)",
        "total_cost_usd": r.get("total_cost_usd"),
        "tokens": dict(tot),
        "tokens_all": sum(tot.values()),
        "modelUsage": mu,
        "duration_ms": r.get("duration_ms"),
        "duration_api_ms": r.get("duration_api_ms"),
        "wall_s": info.get("wall_s"),
        "num_turns": info.get("num_turns_total", r.get("num_turns")),
        "result_events": info.get("result_events"),
        "tool_calls_main_stream": info.get("tool_calls"),
        "status": info.get("status"),
        "usage_main_thread_only": r.get("usage"),  # справочно: без сабагентов
    }


def info_from_transcript(path: Path, wall_s: float | None, status: str | None) -> dict:
    """Пересборка сведений о прогоне из transcript.jsonl (для arena rescan)."""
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
    return info
