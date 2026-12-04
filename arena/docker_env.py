"""Инфраструктура docker-изоляции (DESIGN.md §7): образы, внутренняя сеть, egress-прокси, зависимости цели.

- arena-net-<cell> — своя внутренняя сеть (--internal) на каждый прогон;
- arena-egress — mitmproxy с аддоном docker/inject_auth.py: пускает только api.anthropic.com:443,
  подставляет настоящий токен вместо фиктивного, чужие ключи отклоняет;
- образы arena-base (claude + общий тулинг) и arena-<lang> (тулинг языка цели), собираются из docker/.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from .config import ROOT

DOCKER_DIR = ROOT / "docker"


def _run(args: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, **kw)


def _image_exists(tag: str) -> bool:
    return _run(["docker", "image", "inspect", tag]).returncode == 0


def ensure_image(tag: str):
    name = tag.split(":")[0]
    if _image_exists(tag):
        return
    if name != "arena-base":
        ensure_image("arena-base:latest")
    dockerfile = DOCKER_DIR / f"Dockerfile.{name.removeprefix('arena-')}"
    if not dockerfile.exists():
        raise SystemExit(f"нет {dockerfile} для образа {tag}")
    print(f"[docker] build {tag}", flush=True)
    r = _run(["docker", "build", "-q", "-t", tag, "-f", str(dockerfile), str(DOCKER_DIR)])
    if r.returncode:
        raise SystemExit(f"сборка {tag} не удалась:\n{r.stderr[-2000:]}")


def image_id(tag: str) -> str:
    return _run(["docker", "image", "inspect", "-f", "{{.Id}}", tag]).stdout.strip()


STATE = ROOT / ".arena"          # локальное состояние стенда (в .gitignore): CA прокси, фиктивный токен
PROXY_IMAGE = "mitmproxy/mitmproxy:12.3.1"
PROXY_NAME = "arena-egress"


def _dummy_token() -> str:
    p = STATE / "dummy_token"
    if not p.exists():
        import secrets
        STATE.mkdir(exist_ok=True)
        p.write_text("sk-ant-oat01-arena-" + secrets.token_hex(32))
    return p.read_text().strip()


def _token_file(runner: dict) -> Path:
    """Файл с настоящим токеном для прокси (монтируется в прокси только на чтение)."""
    import os
    env = os.environ.get(runner.get("token_env", "CLAUDE_CODE_OAUTH_TOKEN"))
    if env:
        STATE.mkdir(exist_ok=True)
        p = STATE / "proxy_token"
        p.write_text(env)
        p.chmod(0o600)
        return p
    p = Path(os.path.expanduser(runner.get("token_file", "")))
    if not p.is_file():
        raise SystemExit("нет токена claude для прокси (см. runners/claude.yaml: token_env / token_file)")
    return p


def proxy_info(runner: dict) -> dict:
    d = runner.get("docker") or {}
    return {"image": PROXY_IMAGE, "image_id": image_id(PROXY_IMAGE), "egress_allow": d.get("egress_allow"),
            "auth": "прокси подставляет токен; в контейнере агента только фиктивный токен; чужие ключи — 403"}


def ensure_proxy(runner: dict):
    """Запускает egress-прокси (mitmproxy + аддон docker/inject_auth.py), если он не запущен с теми же настройками."""
    d = runner.get("docker") or {}
    allow = ",".join(d.get("egress_allow", ["api.anthropic.com"]))
    if not _image_exists(PROXY_IMAGE):
        r = _run(["docker", "pull", "-q", PROXY_IMAGE])
        if r.returncode:
            raise SystemExit(f"не удалось скачать {PROXY_IMAGE}: {r.stderr}")
    st = _run(["docker", "inspect", "-f", "{{.State.Running}} {{range .Config.Env}}{{.}};{{end}}", PROXY_NAME])
    if st.returncode == 0 and st.stdout.startswith("true") and f"ARENA_ALLOW={allow};" in st.stdout \
            and f"ARENA_DUMMY_TOKEN={_dummy_token()};" in st.stdout:
        return
    _run(["docker", "rm", "-f", PROXY_NAME])
    conf = STATE / "mitm"
    conf.mkdir(parents=True, exist_ok=True)
    r = _run(["docker", "run", "-d", "--name", PROXY_NAME, "--network", "bridge", "--restart", "unless-stopped",
              "-e", f"ARENA_ALLOW={allow}", "-e", f"ARENA_DUMMY_TOKEN={_dummy_token()}",
              "-v", f"{conf}:/home/mitmproxy/.mitmproxy",
              "-v", f"{DOCKER_DIR / 'inject_auth.py'}:/addon/inject_auth.py:ro",
              "-v", f"{_token_file(runner)}:/run/secrets/claude_token:ro",
              PROXY_IMAGE, "mitmdump", "--listen-port", "3128", "-s", "/addon/inject_auth.py",
              "--set", "connection_strategy=lazy", "--set", "flow_detail=0"])
    if r.returncode:
        raise SystemExit(f"не удалось запустить {PROXY_NAME}: {r.stderr}")
    import time
    for _ in range(50):
        if (conf / "mitmproxy-ca-cert.pem").exists():
            break
        time.sleep(0.2)


def ca_cert() -> Path:
    return STATE / "mitm" / "mitmproxy-ca-cert.pem"


def dummy_token() -> str:
    return _dummy_token()


def create_cell_network(cell: str) -> str:
    """Отдельная внутренняя сеть на ячейку: параллельные прогоны не видят друг друга; выход только через прокси."""
    net = f"arena-net-{cell}"
    _run(["docker", "network", "rm", net])
    r = _run(["docker", "network", "create", "--internal", net])
    if r.returncode:
        raise RuntimeError(f"docker network create {net}: {r.stderr}")
    r = _run(["docker", "network", "connect", "--alias", PROXY_NAME, net, PROXY_NAME])
    if r.returncode:
        raise RuntimeError(f"подключение прокси к {net}: {r.stderr}")
    return net


def remove_cell_network(net: str):
    _run(["docker", "network", "disconnect", "-f", net, PROXY_NAME])
    _run(["docker", "network", "rm", net])


def image_for(runner: dict, target: dict) -> str:
    images = (runner.get("docker") or {}).get("images", {})
    return images.get(target.get("language"), images.get("default", "arena-base:latest"))


# Установка зависимостей цели до прогона (с сетью, без скриптов и плагинов пакетного менеджера).
PREPARE = {
    "php": ("composer.json", ["composer", "install", "--no-scripts", "--no-plugins", "--no-interaction",
                              "--no-progress", "--ignore-platform-reqs"], {}),
    # go mod vendor: зависимости кладутся в vendor/ цели, сборка в контейнере офлайн (-mod=vendor)
    "go": ("go.mod", ["go", "mod", "vendor"], {"GOFLAGS": ""}),
}


def prepare_deps(target: dict, snapshot: Path, image: str) -> tuple[Path, dict]:
    """Копия снимка с установленными зависимостями: snapshots/<id>-<sha12>-deps/. Кэшируется."""
    spec = PREPARE.get(target.get("language"))
    if target.get("deps") is False:
        return snapshot, {"deps": "skipped (deps: false в targets.yaml)"}
    if not spec or not (snapshot / spec[0]).exists():
        return snapshot, {"deps": "none"}
    dest = snapshot.parent / f"{snapshot.name}-deps"
    marker = dest / ".arena-deps.json"
    if marker.exists():
        return dest, json.loads(marker.read_text())
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(snapshot, dest)
    import os
    print(f"[deps] {target['id']}: {' '.join(spec[1])}", flush=True)
    try:
        r = _run(["docker", "run", "--rm", "--network", "bridge", "--user", f"{os.getuid()}:{os.getgid()}",
                  "-e", "HOME=/tmp", "-e", "COMPOSER_HOME=/tmp/composer",
                  *[x for k, v in spec[2].items() for x in ("-e", f"{k}={v}")],
                  "-v", f"{dest}:/src", "-w", "/src", image] + spec[1], timeout=1800)
        code, log = r.returncode, (r.stdout + r.stderr)[-1500:]
    except subprocess.TimeoutExpired:
        code, log = -1, "timeout"
    meta = {"deps": "installed" if code == 0 else "failed", "command": " ".join(spec[1]),
            "image": image, "image_id": image_id(image), "exit_code": code, "log_tail": log}
    if code != 0:
        # неудача не кэшируется: прогон идёт по чистому снимку, причина — в manifest
        shutil.rmtree(dest, ignore_errors=True)
        return snapshot, meta
    marker.write_text(json.dumps(meta, indent=2))
    return dest, meta
