"""mitmproxy addon for the bench's egress proxy.

- Allows only hosts from ARENA_ALLOW (default api.anthropic.com), port 443 only.
- The agent container holds a dummy token ARENA_DUMMY_TOKEN; the proxy requires exactly that token
  and swaps it for the real one from /run/secrets/claude_token. Any other key
  (Authorization/x-api-key) gets 403: data cannot be sent out through the API with a foreign key.
- Hosts from ARENA_PASSTHRU (exact names, or suffixes starting with ".") are tunnelled without TLS
  interception (mitmproxy ignore_hosts) and without token swapping: used for runners whose protocol
  cannot be re-authenticated at the proxy (cursor-agent). Everything else is still denied.
- Responses are streamed (SSE).
Logs one line per request: allow/deny host path.
"""
import os

from mitmproxy import http

ALLOW = {h.strip().lower() for h in os.environ.get("ARENA_ALLOW", "api.anthropic.com").split(",") if h.strip()}
PASSTHRU = {h.strip().lower() for h in os.environ.get("ARENA_PASSTHRU", "").split(",") if h.strip()}
DUMMY = os.environ["ARENA_DUMMY_TOKEN"]
try:
    with open("/run/secrets/claude_token") as f:
        REAL = f.read().strip()
except OSError:
    REAL = ""


def _passthru(host: str) -> bool:
    host = host.lower()
    return any(host == p or (p.startswith(".") and host.endswith(p)) for p in PASSTHRU)


def _deny(flow: http.HTTPFlow, why: str):
    print(f"deny {why} {flow.request.pretty_host} {flow.request.path[:80]}", flush=True)
    flow.response = http.Response.make(403, b"blocked by arena egress proxy\n", {"content-type": "text/plain"})


def http_connect(flow: http.HTTPFlow):
    host = flow.request.host.lower()
    if flow.request.port != 443 or (host not in ALLOW and not _passthru(host)):
        _deny(flow, "connect")
    elif _passthru(host):
        print(f"allow-tunnel {host}", flush=True)


def request(flow: http.HTTPFlow):
    h = flow.request
    if h.pretty_host.lower() not in ALLOW or h.scheme != "https":
        return _deny(flow, "host")
    if "x-api-key" in h.headers:
        return _deny(flow, "foreign-api-key")
    if not REAL or h.headers.get("authorization", "") != f"Bearer {DUMMY}":
        return _deny(flow, "foreign-auth")
    h.headers["authorization"] = f"Bearer {REAL}"
    print(f"allow {h.method} {h.pretty_host} {h.path.split('?')[0][:80]}", flush=True)


def responseheaders(flow: http.HTTPFlow):
    flow.response.stream = True
