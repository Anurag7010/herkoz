"""M7 acceptance: `herkoz proxy` in front of a real MCP server.

The server is the reference time server, https://pypi.org/project/mcp-server-time/ (MIT), fetched
by `uvx`. A scripted JSON-RPC client talks to it directly and then through the proxy; no model is
involved. The sessions run with a temporary HOME, so no pins or logs of yours are read or written.

    uv run python bench/demo/proxy_real.py
"""

import json
import os
import platform
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

SERVER = ["uvx", "mcp-server-time==2026.11.27"]
OUT = Path(__file__).resolve().parents[1] / "results" / "m7_proxy.json"
PROXY = [sys.executable, "-c", "from herkoz.cli import main; raise SystemExit(main())"]
PROXY += ["proxy", "--name", "time", "--"]


def session(command: list[str], env: dict) -> dict:
    """initialize, tools/list and one tools/call, each waiting for its reply."""
    hello = {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "herkoz-bench", "version": "0"},
    }
    call = {"name": "get_current_time", "arguments": {"timezone": "UTC"}}
    requests = [("initialize", hello), ("tools/list", {}), ("tools/call", call)]
    replies = {}
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env) as p:

        def send(message: dict) -> None:
            p.stdin.write((json.dumps({"jsonrpc": "2.0", **message}) + "\n").encode())
            p.stdin.flush()

        for ident, (method, params) in enumerate(requests, 1):
            send({"id": ident, "method": method, "params": params})
            while "method" in (reply := json.loads(p.stdout.readline())):
                pass  # a notification from the server
            replies[method] = reply
            if method == "initialize":
                send({"method": "notifications/initialized"})
        p.stdin.close()
        p.wait(timeout=30)
    return replies


def main() -> int:
    cache = subprocess.run(["uv", "cache", "dir"], capture_output=True, text=True).stdout.strip()
    with tempfile.TemporaryDirectory() as home:
        env = {**os.environ, "HOME": home, "UV_CACHE_DIR": cache}
        direct = session(SERVER, env)
        proxied = session([*PROXY, *SERVER], env)
        log = (Path(home) / ".herkoz" / "audit.jsonl").read_text().splitlines()
    call = proxied["tools/call"]["result"]
    result = {
        "server": SERVER[1],
        "server_info": proxied["initialize"]["result"]["serverInfo"],
        "protocol_version": proxied["initialize"]["result"]["protocolVersion"],
        "tools": [t["name"] for t in proxied["tools/list"]["result"]["tools"]],
        "initialize_same_as_direct": proxied["initialize"] == direct["initialize"],
        "tools_list_same_as_direct": proxied["tools/list"] == direct["tools/list"],
        "call_forwarded": not call.get("isError") and "UTC" in call["content"][0]["text"],
        "audit_decisions": [json.loads(line).get("decision") for line in log],
        "python": platform.python_version(),
        "platform": platform.platform(),
        "timestamp": datetime.now(UTC).isoformat(),
    }
    OUT.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    ok = result["initialize_same_as_direct"] and result["tools_list_same_as_direct"]
    return 0 if ok and result["call_forwarded"] else 1


if __name__ == "__main__":
    sys.exit(main())
