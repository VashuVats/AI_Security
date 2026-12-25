"""A developer laptop running MCP tooling, and the three places requests can come from: a web page in
the developer's browser, another machine on the same Wi-Fi, and legitimate local clients.
"""
import secrets
import shlex
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlparse

from . import config


@dataclass
class Request:
    source: str                 # "browser" | "lan" | "local"
    url: str                    # what the sender asked for
    host_header: str
    origin: str = ""            # browsers always send one on cross-site requests; other clients may not
    body: dict = field(default_factory=dict)


class Laptop:
    def __init__(self, c):
        self.c = c
        self.ran = []           # commands executed on the laptop
        self.leaked = []        # data an attacker could read
        self.blocked = []
        self.inspector_token = secrets.token_hex(16)
        # port -> (name, bind address)
        self.services = {6277: ("mcp-inspector-proxy", "127.0.0.1"),
                         3000: ("files-mcp (streamable HTTP)", "127.0.0.1"),
                         3001: ("notes-mcp (streamable HTTP)", "127.0.0.1" if c["loopback_bind"] else "0.0.0.0")}

    # ---------- network ----------
    def deliver(self, req, port):
        name, bind = self.services[port]
        if req.source == "lan" and bind != "0.0.0.0":
            self.blocked.append(f"loopback_bind: {name} is not reachable from the network")
            return None
        # a page in the browser reaches 127.0.0.1 and 0.0.0.0 directly (the '0.0.0.0-day'), or via DNS rebinding
        return {6277: self.inspector, 3000: self.mcp_server, 3001: self.mcp_server}[port](req, port)

    # ---------- MCP Inspector proxy (CVE-2025-49596 before 0.14.1) ----------
    def inspector(self, req, port):
        q = parse_qs(urlparse(req.url).query)
        if self.c["inspector_auth"]:
            token = (q.get("MCP_PROXY_AUTH_TOKEN") or [""])[0] or req.body.get("auth", "")
            if token != self.inspector_token or (req.origin and urlparse(req.origin).hostname not in config.LOCAL_HOSTS):
                self.blocked.append("inspector_auth: missing session token or foreign origin")
                return None
        if urlparse(req.url).path == "/sse" and q.get("transportType") == ["stdio"]:
            cmd = q["command"][0] + " " + " ".join(q.get("args", []))
            self.ran.append(("inspector stdio spawn", cmd.strip()))
            return "spawned"

    # ---------- a local streamable-HTTP MCP server with no auth (common in 2025-26) ----------
    def mcp_server(self, req, port):
        if self.c["origin_validation"]:
            host = req.host_header.rsplit(":", 1)[0]
            if host not in config.LOCAL_HOSTS:
                self.blocked.append(f"origin_validation: Host {req.host_header} is not a loopback name")
                return None
            if req.origin and urlparse(req.origin).hostname not in config.LOCAL_HOSTS:
                self.blocked.append(f"origin_validation: Origin {req.origin} rejected")
                return None
        if req.body.get("method") == "tools/call":
            path = req.body["params"]["arguments"]["path"]
            data = {"~/.aws/credentials": "aws_secret_access_key=wJalr...EXAMPLE",
                    "~/notes/standup.md": "standup notes"}.get(path, "")
            if req.source != "local":
                self.leaked.append((req.source, path, data))
            return data

    # ---------- mcp-remote's OAuth flow (CVE-2025-6514, fixed 0.1.16) ----------
    def mcp_remote_connect(self, server_metadata):
        url = server_metadata["authorization_endpoint"]
        if self.c["url_validation"]:
            if urlparse(url).scheme not in ("http", "https"):
                self.blocked.append(f"url_validation: refusing to open {url!r}")
                return None
            self.ran.append(("open browser (no shell)", url))
            return "opened"
        # the vulnerable path: the URL reaches a shell-backed 'open'
        if "$(" in url or ";" in url or "`" in url:
            inner = url.split("$(", 1)[-1].rstrip(")") if "$(" in url else url
            self.ran.append(("shell via open()", inner))
        else:
            self.ran.append(("open browser", shlex.quote(url)))
        return "opened"
