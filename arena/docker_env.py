"""Docker isolation infrastructure (DESIGN.md §7): images, internal network, egress proxy, target dependencies.

- arena-net-<cell>: a separate internal network (--internal) for each run;
- arena-egress: mitmproxy with the docker/inject_auth.py addon; allows only api.anthropic.com:443,
  swaps the dummy token for the real one, rejects foreign keys;
- images arena-base (claude + common tooling) and arena-<lang> (target language tooling), built from docker/.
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


def ensure_image(tag: str, platform: str | None = None):
    name = tag.split(":")[0]
    if _image_exists(tag):
        return
    dockerfile = DOCKER_DIR / f"Dockerfile.{name.removeprefix('arena-')}"
    if not dockerfile.exists():
        raise SystemExit(f"no {dockerfile} for image {tag}")
    if name != "arena-base" and "arena-base" in dockerfile.read_text():
        ensure_image("arena-base:latest")
    print(f"[docker] build {tag}", flush=True)
    plat = ["--platform", platform] if platform else []
    r = _run(["docker", "build", "-q", *plat, "-t", tag, "-f", str(dockerfile), str(DOCKER_DIR)])
    if r.returncode:
        raise SystemExit(f"building {tag} failed:\n{r.stderr[-2000:]}")


def image_id(tag: str) -> str:
    return _run(["docker", "image", "inspect", "-f", "{{.Id}}", tag]).stdout.strip()


STATE = ROOT / ".arena"          # local bench state (in .gitignore): proxy CA, dummy token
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
    """File with the real claude token for the proxy (mounted into the proxy read-only).
    Runners that do not swap tokens at the proxy (cursor) get an empty file."""
    import os
    if not runner.get("proxy_swaps_token", True):
        STATE.mkdir(exist_ok=True)
        p = STATE / "proxy_token_empty"
        p.write_text("")
        return p
    env = os.environ.get(runner.get("token_env", "CLAUDE_CODE_OAUTH_TOKEN"))
    if env:
        STATE.mkdir(exist_ok=True)
        p = STATE / "proxy_token"
        p.write_text(env)
        p.chmod(0o600)
        return p
    p = Path(os.path.expanduser(runner.get("token_file", "")))
    if not p.is_file():
        raise SystemExit("no claude token for the proxy (see runners/claude.yaml: token_env / token_file)")
    return p


def proxy_info(runner: dict) -> dict:
    d = runner.get("docker") or {}
    info = {"image": PROXY_IMAGE, "image_id": image_id(PROXY_IMAGE), "egress_allow": d.get("egress_allow"),
            "egress_passthru": d.get("egress_passthru")}
    info["auth"] = ("the proxy injects the token; the agent container holds only a dummy token; foreign keys get 403"
                    if runner.get("proxy_swaps_token", True) else
                    "no token swap: the runner's own login is inside the container; egress limited to the "
                    "runner's hosts (TLS tunnelled, not inspected)")
    return info


def ensure_proxy(runner: dict, name: str = PROXY_NAME):
    """Starts the egress proxy (mitmproxy + docker/inject_auth.py addon) unless it already runs with the same settings."""
    d = runner.get("docker") or {}
    allow = ",".join(d.get("egress_allow", ["api.anthropic.com"]))
    passthru = ",".join(d.get("egress_passthru", []))
    ignore = "|".join(("^(.+\\.)?" + h.lstrip(".").replace(".", "\\.") + ":443$") if h.startswith(".")
                      else ("^" + h.replace(".", "\\.") + ":443$") for h in d.get("egress_passthru", []))
    if not _image_exists(PROXY_IMAGE):
        r = _run(["docker", "pull", "-q", PROXY_IMAGE])
        if r.returncode:
            raise SystemExit(f"failed to pull {PROXY_IMAGE}: {r.stderr}")
    st = _run(["docker", "inspect", "-f", "{{.State.Running}} {{range .Config.Env}}{{.}};{{end}}", name])
    if st.returncode == 0 and st.stdout.startswith("true") and f"ARENA_ALLOW={allow};" in st.stdout \
            and f"ARENA_DUMMY_TOKEN={_dummy_token()};" in st.stdout and f"ARENA_PASSTHRU={passthru};" in st.stdout:
        return
    _run(["docker", "rm", "-f", name])
    conf = STATE / "mitm"
    conf.mkdir(parents=True, exist_ok=True)
    r = _run(["docker", "run", "-d", "--name", name, "--network", "bridge", "--restart", "unless-stopped",
              "-e", f"ARENA_ALLOW={allow}", "-e", f"ARENA_DUMMY_TOKEN={_dummy_token()}",
              "-e", f"ARENA_PASSTHRU={passthru}",
              "-v", f"{conf}:/home/mitmproxy/.mitmproxy",
              "-v", f"{DOCKER_DIR / 'inject_auth.py'}:/addon/inject_auth.py:ro",
              "-v", f"{_token_file(runner)}:/run/secrets/claude_token:ro",
              PROXY_IMAGE, "mitmdump", "--listen-port", "3128", "-s", "/addon/inject_auth.py",
              "--set", "connection_strategy=lazy", "--set", "flow_detail=0"]
             + (["--set", f"ignore_hosts={ignore}"] if ignore else []))
    if r.returncode:
        raise SystemExit(f"failed to start {name}: {r.stderr}")
    import time
    for _ in range(50):
        if (conf / "mitmproxy-ca-cert.pem").exists():
            break
        time.sleep(0.2)


def ca_cert() -> Path:
    return STATE / "mitm" / "mitmproxy-ca-cert.pem"


def dummy_token() -> str:
    return _dummy_token()


def create_cell_network(cell: str, proxy: str = PROXY_NAME) -> str:
    """A separate internal network per cell: parallel runs cannot see each other; the only way out is the proxy."""
    net = f"arena-net-{cell}"
    _run(["docker", "network", "rm", net])
    r = _run(["docker", "network", "create", "--internal", net])
    if r.returncode:
        raise RuntimeError(f"docker network create {net}: {r.stderr}")
    r = _run(["docker", "network", "connect", "--alias", proxy, net, proxy])
    if r.returncode:
        raise RuntimeError(f"connecting the proxy to {net}: {r.stderr}")
    return net


def remove_cell_network(net: str, proxy: str = PROXY_NAME):
    _run(["docker", "network", "disconnect", "-f", net, proxy])
    _run(["docker", "network", "rm", net])


def image_for(runner: dict, target: dict) -> str:
    images = (runner.get("docker") or {}).get("images", {})
    return images.get(target.get("language"), images.get("default", "arena-base:latest"))


# Target dependencies are installed before the run (with network, without package-manager scripts and plugins).
PREPARE = {
    "php": ("composer.json", ["composer", "install", "--no-scripts", "--no-plugins", "--no-interaction",
                              "--no-progress", "--ignore-platform-reqs"], {}),
    # go mod vendor: dependencies go into the target's vendor/, the build in the container is offline (-mod=vendor)
    "go": ("go.mod", ["go", "mod", "vendor"], {"GOFLAGS": ""}),
}


def prepare_deps(target: dict, snapshot: Path, image: str) -> tuple[Path, dict]:
    """A copy of the snapshot with dependencies installed: snapshots/<id>-<sha12>-deps/. Cached."""
    spec = PREPARE.get(target.get("language"))
    if target.get("deps") is False:
        return snapshot, {"deps": "skipped (deps: false in targets.yaml)"}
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
        # a failure is not cached: the run uses the clean snapshot, the reason goes into the manifest
        shutil.rmtree(dest, ignore_errors=True)
        return snapshot, meta
    marker.write_text(json.dumps(meta, indent=2))
    return dest, meta
