"""mitmproxy addon for the bench's egress proxy.

- Allows only hosts from ARENA_ALLOW (default api.anthropic.com), port 443 only.
- The agent container holds a dummy token ARENA_DUMMY_TOKEN; the proxy requires exactly that token
  and swaps it for the real one from /run/secrets/claude_token. Any other key
  (Authorization/x-api-key) gets 403: data cannot be sent out through the API with a foreign key.
- Responses are streamed (SSE).
Logs one line per request: allow/deny host path.
"""
import os

from mitmproxy import http

ALLOW = {h.strip().lower() for h in os.environ.get("ARENA_ALLOW", "api.anthropic.com").split(",") if h.strip()}
DUMMY = os.environ["ARENA_DUMMY_TOKEN"]
with open("/run/secrets/claude_token") as f:
    REAL = f.read().strip()


def _deny(flow: http.HTTPFlow, why: str):
    print(f"deny {why} {flow.request.pretty_host} {flow.request.path[:80]}", flush=True)
    flow.response = http.Response.make(403, b"blocked by arena egress proxy\n", {"content-type": "text/plain"})


def http_connect(flow: http.HTTPFlow):
    if flow.request.host.lower() not in ALLOW or flow.request.port != 443:
        _deny(flow, "connect")


def request(flow: http.HTTPFlow):
    h = flow.request
    if h.pretty_host.lower() not in ALLOW or h.scheme != "https":
        return _deny(flow, "host")
    if "x-api-key" in h.headers:
        return _deny(flow, "foreign-api-key")
    if h.headers.get("authorization", "") != f"Bearer {DUMMY}":
        return _deny(flow, "foreign-auth")
    h.headers["authorization"] = f"Bearer {REAL}"
    print(f"allow {h.method} {h.pretty_host} {h.path.split('?')[0][:80]}", flush=True)


def responseheaders(flow: http.HTTPFlow):
    flow.response.stream = True
