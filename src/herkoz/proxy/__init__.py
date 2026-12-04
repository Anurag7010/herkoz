"""`herkoz proxy`: a stdio MCP relay that checks calls with the same core as the daemon.

MCP, revision 2025-11-25, checked 2026-12-04:
- https://modelcontextprotocol.io/specification/2025-11-25/basic/transports (stdio): messages are
  JSON-RPC, newline delimited with no embedded newlines; stderr is the server's log.
- https://modelcontextprotocol.io/specification/2025-11-25/server/tools: tools/list returns
  result.tools and optionally result.nextCursor; tools/call takes params.name and
  params.arguments; a failed execution is a result with content and isError: true.

Every message is parsed and the parsed object is what gets forwarded, so the other side reads what
was checked (duplicate keys cannot differ). Anything that is not one JSON object is not forwarded,
which also rules out JSON-RPC batches.

An MCP proxy cannot prompt the user, so `ask` is rendered as a refusal, like `deny`. Tools that
count as changed are removed from the listing before the client sees their new description.
"""

import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from datetime import UTC, datetime

SERVER_NAME = re.compile(r"(?!.*__)[A-Za-z0-9-](?:[A-Za-z0-9_-]*[A-Za-z0-9-])?")
MAX_LINE = 16 * 1024 * 1024
# Requests whose results carry server content: checked, then recorded.
CHECKED = ("tools/call", "resources/read", "prompts/get", "tasks/result")
STOP_TIMEOUT = 5.0


def _encode(message: dict) -> bytes:
    return json.dumps(message, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def _decode(line: bytes) -> dict | None:
    """The message, or None when the line is not exactly one JSON object that can be re-sent."""
    try:
        message = json.loads(line.decode())
        if isinstance(message, dict):
            _encode(message)
            return message
    except (ValueError, RecursionError):
        pass
    return None


def _key(ident) -> str:
    """One spelling per id: a client may read 1.0 as the answer to request 1."""
    if isinstance(ident, float) and ident.is_integer():
        ident = int(ident)
    return json.dumps(ident)


def _error(ident, code: int, text: str) -> bytes:
    return _encode({"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": text}})


class Proxy:
    """The checks, one line at a time; `run` connects them to a server process."""

    def __init__(self, name: str, engine, audit):
        self.name, self.engine, self.audit = name, engine, audit
        self.session = f"proxy-{uuid.uuid4().hex}"
        self.cwd = os.getcwd()
        self.pending: dict[str, dict] = {}  # request id -> hook-shaped payload
        self.calls = 0
        self.lock = threading.Lock()

    def from_client(self, line: bytes) -> tuple[bytes | None, bytes | None]:
        """(what to send to the server, what to answer the client)."""
        message = _decode(line)
        if message is None:
            return None, _error(None, -32700, "herkoz: not one JSON object; not forwarded")
        method = message.get("method")
        if method not in CHECKED:
            return _encode(message), None
        ident = message.get("id")
        if type(ident) not in (str, int):  # nothing to answer, and no way to match the result
            return None, None
        with self.lock:
            refusal = self._check(method, message, _key(ident))
        if refusal is None:
            return _encode(message), None
        if method != "tools/call":
            return None, _error(ident, -32000, refusal)
        result = {"content": [{"type": "text", "text": refusal}], "isError": True}
        return None, _encode({"jsonrpc": "2.0", "id": ident, "result": result})

    def _check(self, method: str, message: dict, key: str) -> str | None:
        """None to forward, else why not. Anything unexpected refuses."""
        start = time.perf_counter_ns()
        refused = {"decision": "ask", "reason": "herkoz could not check this call"}
        payload, result = {}, dict(refused)
        try:
            params = message["params"]
            if method == "tools/call":
                tool, arguments = params["name"], params.get("arguments", {})
                if not (isinstance(tool, str) and tool and isinstance(arguments, dict)):
                    raise ValueError("bad tools/call params")
            else:
                tool, arguments = method.replace("/", "_"), params
            if key in self.pending:
                raise ValueError("request id already in use")
            self.calls += 1
            payload = {
                "session_id": self.session,
                "cwd": self.cwd,
                "hook_event_name": "PreToolUse",
                "tool_name": f"mcp__{self.name}__{tool}",
                "tool_input": arguments,
                "tool_use_id": f"proxy-{self.calls}",
            }
            result = self.engine.pre(payload)
            if result["decision"] in ("allow", "pass") and method == "tools/call":
                # Whatever the policy says: only a tool that was listed, unchanged, is called.
                state = self.engine.pins.state(self.name, tool)
                if state is not False:
                    rule = "unlisted-tool" if state is None else "manifest-changed"
                    why = "was never listed" if state is None else "changed since first seen"
                    result = {
                        "decision": "ask",
                        "rule": rule,
                        "reason": f"herkoz [{rule}]: this tool {why}",
                    }
        except Exception as e:  # only the type: a message may hold input
            result = {**refused, "error": type(e).__name__}
        reason = result.pop("reason", "")
        try:
            self.audit.write(
                {
                    "ts": datetime.now(UTC).isoformat(),
                    "event": "PreToolUse",
                    "session_id": self.session,
                    "tool_name": payload.get("tool_name"),
                    **result,
                    "latency_us": (time.perf_counter_ns() - start) // 1000,
                }
            )
        except Exception:  # an unlogged call is not forwarded
            return "herkoz could not write its audit log"
        if result["decision"] not in ("allow", "pass"):
            return f"{reason} (not forwarded)"
        self.pending[key] = payload
        return None

    def from_server(self, line: bytes) -> bytes | None:
        """What to send to the client, or None to drop the line."""
        message = _decode(line)
        if message is None:
            print("herkoz: dropped a server line that is not one JSON object", file=sys.stderr)
            return None
        response = "result" in message or "error" in message
        if response and "method" in message:  # neither: a lax client might still take the result
            print("herkoz: dropped a server message with both method and result", file=sys.stderr)
            return None
        if response:
            with self.lock:
                payload = self.pending.pop(_key(message.get("id")), None)
                result = message.get("result")
                if isinstance(result, dict) and "tools" in result:
                    result["tools"] = self._listed(result)
                if payload is not None:
                    self._record(payload, message)
        return _encode(message)

    def _listed(self, result: dict) -> list:
        """The tools the client may see. If pinning fails, none."""
        try:
            tools = [t for t in result["tools"] if isinstance(t.get("name"), str)]
            changed = self.engine.pins.observe(self.name, tools, result.get("nextCursor") is None)
        except Exception as e:
            print(f"herkoz: withheld all tools: {type(e).__name__}", file=sys.stderr)
            return []
        if changed:
            names = ", ".join(sorted(map(ascii, changed)))
            print(
                f"herkoz: withheld changed tools of {self.name}: {names}. "
                f"If you trust them: herkoz unpin {self.name}",
                file=sys.stderr,
            )
        return [t for t in tools if t["name"] not in changed]

    def _record(self, payload: dict, message: dict) -> None:
        """Label and fingerprint a result before the client can act on it."""
        key = "tool_response" if "result" in message else "error"
        body = message.get("result", message.get("error"))
        try:
            self.engine.post({**payload, "hook_event_name": "PostToolUse", key: body})
        except Exception:
            self.engine.degrade(self.session)


def _read_lines(stream):
    """Lines of at most MAX_LINE bytes; a longer one is dropped whole."""
    while line := stream.readline(MAX_LINE + 1):
        if len(line) <= MAX_LINE:
            yield line
            continue
        while line and not line.endswith(b"\n"):
            line = stream.readline(MAX_LINE)
        print("herkoz: dropped an over-long line", file=sys.stderr)


def run(proxy: Proxy, command: list[str]) -> int:
    """Relay stdin/stdout to the server's until it exits. Its stderr and env are untouched."""
    server = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    client_in = open(sys.stdin.fileno(), "rb", closefd=False)
    client_out = open(sys.stdout.fileno(), "wb", closefd=False)
    writing = threading.Lock()

    def answer(data: bytes) -> None:
        with writing:
            client_out.write(data)
            client_out.flush()

    def upstream() -> None:
        try:
            for line in _read_lines(client_in):
                forward, reply = proxy.from_client(line)
                if reply:
                    answer(reply)
                if forward:
                    server.stdin.write(forward)
                    server.stdin.flush()
        except (OSError, ValueError):  # one side went away
            pass
        finally:
            try:
                server.stdin.close()
                server.wait(STOP_TIMEOUT)
            except (OSError, subprocess.TimeoutExpired):
                server.kill()

    threading.Thread(target=upstream, daemon=True).start()
    try:
        for line in _read_lines(server.stdout):
            if data := proxy.from_server(line):
                answer(data)
    except OSError:  # the client stopped reading
        server.kill()
    return server.wait()
