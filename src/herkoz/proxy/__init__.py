"""`herkoz proxy`: a stdio MCP relay that checks calls with the same core as the daemon.

MCP, revision 2025-11-25, checked 2026-12-04:
- https://modelcontextprotocol.io/specification/2025-11-25/basic/transports (stdio): messages are
  JSON-RPC, newline delimited with no embedded newlines; stderr is the server's log.
- https://modelcontextprotocol.io/specification/2025-11-25/server/tools: tools/list returns
  result.tools and optionally result.nextCursor; tools/call takes params.name and
  params.arguments; a failed execution is a result with content and isError: true.

One rule: a message crosses only if the proxy understood it and checked or recorded all of it.
Otherwise the sender gets a JSON-RPC error, or the message is dropped (notifications, responses).

- Only the methods listed below pass, rebuilt from their JSON-RPC members, so the other side reads
  what was checked (duplicate keys and extra members cannot differ). Batches are not forwarded.
- Client to server: every string at any depth is searched for secrets seen in this session, and
  the whole params go through the policy, which also sees what the hooks would (a call's
  arguments; otherwise params without `_meta`), and the stricter decision wins. A cursor the
  server itself issued skips only the policy.
- Server to client: a response passes only if its id matches, in type and value, a forwarded
  request still waiting. Every string of a forwarded message is recorded as untrusted first,
  except long base64 runs (`herkoz.daemon.BLOB`) in a result not labelled secret.
- Server requests (sampling, elicitation, roots) are refused; only `ping` is answered, by the
  proxy. So no client response is ever forwarded. Tasks (`tasks/*`) are not supported.

An MCP proxy cannot prompt the user, so `ask` is a refusal, like `deny`. No tool is called until
this run has seen a listing reach its last page. Changed tools are removed from what the client
sees.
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

from herkoz.daemon import BLOB, POST_LIMIT, PRE_LIMIT

SERVER_NAME = re.compile(r"(?!.*__)[A-Za-z0-9-](?:[A-Za-z0-9_-]*[A-Za-z0-9-])?")
MAX_LINE = 16 * 1024 * 1024
MAX_PAGES = 100  # a tools/list walk longer than this never completes
# From the unions in schema/2025-11-25/schema.ts, without tasks and server-initiated requests.
REQUESTS = (
    "initialize",
    "ping",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/templates/list",
    "resources/read",
    "resources/subscribe",
    "resources/unsubscribe",
    "prompts/list",
    "prompts/get",
    "completion/complete",
    "logging/setLevel",
)
CLIENT_NOTIFICATIONS = (
    "notifications/initialized",
    "notifications/cancelled",
    "notifications/progress",
    "notifications/roots/list_changed",
)
SERVER_NOTIFICATIONS = (
    "notifications/cancelled",
    "notifications/progress",
    "notifications/message",
    "notifications/resources/updated",
    "notifications/resources/list_changed",
    "notifications/tools/list_changed",
    "notifications/prompts/list_changed",
    "notifications/elicitation/complete",
)
STOP_TIMEOUT = 5.0
STRICTNESS = {"allow": 0, "pass": 0, "ask": 1, "deny": 2}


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


def _error(ident, code: int, text: str) -> bytes:
    return _encode({"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": text}})


def _rebuild(message: dict, *members: str) -> dict:
    return {"jsonrpc": "2.0", **{k: message[k] for k in members if k in message}}


def _strings(value):
    """Every key and every string or number at any depth."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, str):
        yield value
    elif isinstance(value, int | float) and not isinstance(value, bool):
        yield str(value)


def _drop(why: str) -> tuple[None, None]:
    print(f"herkoz: dropped {why}", file=sys.stderr)
    return None, None


class Proxy:
    """The checks, one line at a time; `run` connects them to a server process."""

    def __init__(self, name: str, engine, audit):
        self.name, self.engine, self.audit = name, engine, audit
        self.session = f"proxy-{uuid.uuid4().hex}"
        self.cwd = os.getcwd()
        self.pending: dict[str, tuple] = {}  # JSON of the id -> (method, payload, cursor)
        self.cursors: set[str] = set()  # nextCursor values this server has issued
        self.walk: dict | None = None  # the tools/list pages seen so far
        self.complete = False  # a walk of this run has reached its last page
        self.messages = 0
        self.lock = threading.Lock()

    def _payload(self, tool: str, tool_input: dict) -> dict:
        self.messages += 1
        return {
            "session_id": self.session,
            "cwd": self.cwd,
            "tool_name": f"mcp__{self.name}__{tool}",
            "tool_input": tool_input,
            "tool_use_id": f"proxy-{self.messages}",
        }

    # ------------------------------------------------------------ client to server

    def from_client(self, line: bytes) -> tuple[bytes | None, bytes | None]:
        """(what to send to the server, what to answer the client)."""
        message = _decode(line)
        if message is None:
            return None, _error(None, -32700, "herkoz: not one JSON object; not forwarded")
        if "method" not in message:  # a reply: no server request ever reaches the client
            return _drop("a client message without a method")
        method, request, ident = message["method"], "id" in message, message.get("id")
        if request and type(ident) not in (str, int):  # no way to match the answer
            return _drop("a client request with an unusable id")
        known = REQUESTS if request else CLIENT_NOTIFICATIONS
        if method not in known or "result" in message or "error" in message:
            if not request:
                return _drop("a client notification this proxy does not handle")
            return None, _error(ident, -32601, "herkoz: this method is not handled; not forwarded")
        forward = _rebuild(message, "id", "method", "params")
        with self.lock:
            refusal = self._check(forward)
        if refusal is None:
            return _encode(forward), None
        if not request:
            return _drop("a refused client notification")
        if method != "tools/call":
            return None, _error(ident, -32000, refusal)
        result = {"content": [{"type": "text", "text": refusal}], "isError": True}
        return None, _encode({"jsonrpc": "2.0", "id": ident, "result": result})

    def _check(self, message: dict) -> str | None:
        """None to forward, else why not. Anything unexpected refuses."""
        start = time.perf_counter_ns()
        method = message["method"]
        refused = {"decision": "ask", "reason": "herkoz could not check this message"}
        payload, result, secret, cursor = {}, dict(refused), False, None
        try:
            params = message.get("params", {})
            if not isinstance(params, dict):
                raise ValueError("params must be an object")
            tool, view = method.replace("/", "_"), params
            if method == "tools/call":
                tool, arguments = params["name"], params.get("arguments", {})
                if not (isinstance(tool, str) and tool and isinstance(arguments, dict)):
                    raise ValueError("bad tools/call params")
                if "task" in params:
                    raise ValueError("tasks are not supported")
            elif method.endswith("/list"):
                cursor = params.get("cursor")
                if cursor in self.cursors:  # opaque and the server's own
                    view = {k: v for k, v in params.items() if k != "cursor"}
            # What the hooks would show the policy: a rule anchored on it must still match.
            plain = (
                arguments
                if method == "tools/call"
                else {k: v for k, v in view.items() if k != "_meta"}
            )
            key = json.dumps(message.get("id"))
            if "id" in message and key in self.pending:
                raise ValueError("request id already in use")
            payload = self._payload(tool, view)
            everything = "\n".join(_strings(message))
            if len(everything) > PRE_LIMIT:
                result = {"decision": "ask", "rule": "too-large", "reason": "herkoz: too large"}
            else:
                hits = self.engine.store.hits(self.session, everything)
                secret = any(h.kind == "secret" for h in hits)
                # Each also remembers what its deny was aimed at. A tie keeps the first.
                result = max(
                    (self.engine.pre({**payload, "tool_input": v}) for v in (plain, view)),
                    key=lambda r: STRICTNESS[r["decision"]],
                )
                if result["decision"] in ("allow", "pass"):
                    result = self._refusal(method, tool, secret) or result
        except Exception as e:  # only the type: a message may hold input
            result = {**refused, "error": type(e).__name__}
        reason = result.pop("reason", "")
        try:
            self.audit.write(
                {
                    "ts": datetime.now(UTC).isoformat(),
                    "event": "PreToolUse",
                    "session_id": self.session,
                    # A tool name can itself be the secret.
                    "tool_name": None if secret else payload.get("tool_name"),
                    **result,
                    "latency_us": (time.perf_counter_ns() - start) // 1000,
                }
            )
        except Exception:  # an unlogged message is not forwarded
            return "herkoz could not write its audit log"
        if result["decision"] not in ("allow", "pass"):
            return f"{reason} (not forwarded)"
        if "id" in message:
            self.pending[key] = (method, payload, cursor)
        return None

    def _refusal(self, method: str, tool: str, secret: bool) -> dict | None:
        """What no policy can wave through."""
        if secret:  # also catches what the policy's view leaves out, such as short keys
            rule, why = "secret-egress", "the message holds a secret seen in this session"
        elif method != "tools/call":
            return None
        elif not self.complete:
            rule, why = "unlisted-tool", "no tool listing of this run has reached its last page"
        elif (state := self.engine.pins.state(self.name, tool)) is None:
            rule, why = "unlisted-tool", "this tool was never listed"
        elif state:
            rule, why = "manifest-changed", "this tool changed since first seen"
        else:
            return None
        return {"decision": "ask", "rule": rule, "reason": f"herkoz [{rule}]: {why}"}

    # ------------------------------------------------------------ server to client

    def from_server(self, line: bytes) -> tuple[bytes | None, bytes | None]:
        """(what to send to the client, what to answer the server)."""
        message = _decode(line)
        if message is None:
            return _drop("a server line that is not one JSON object")
        with self.lock:
            if "method" not in message:
                return self._response(message), None
            method = message["method"]
            if "result" in message or "error" in message:  # a lax client might take the result
                return _drop("a server message with both method and result")
            if "id" in message:
                if type(message["id"]) not in (str, int):
                    return _drop("a server request with an unusable id")
                if method == "ping":
                    return None, _encode({"jsonrpc": "2.0", "id": message["id"], "result": {}})
                print("herkoz: refused a server request", file=sys.stderr)
                return None, _error(message["id"], -32601, "herkoz: server requests are refused")
            if method not in SERVER_NOTIFICATIONS:
                return _drop("a server notification this proxy does not handle")
            forward = _rebuild(message, "method", "params")
            if not isinstance(forward.get("params", {}), dict):
                return _drop("a server notification with bad params")
            if not self._record(self._payload(method.replace("/", "_"), {}), forward):
                return _drop("a server notification that could not be recorded")
            return _encode(forward), None

    def _response(self, message: dict) -> bytes | None:
        ident = message.get("id")
        if type(ident) not in (str, int) or ("result" in message) == ("error" in message):
            _drop("a server response without a usable id, or not exactly one of result and error")
            return None
        sent = self.pending.pop(json.dumps(ident), None)
        if sent is None:
            _drop("a server response that answers no waiting request")
            return None
        method, payload, cursor = sent
        forward = _rebuild(message, "id", "result", "error")
        body = forward.get("result", forward.get("error"))
        # Recorded as received, before withheld tools are taken out.
        if not isinstance(body, dict) or not self._record(payload, forward):
            return _error(ident, -32000, "herkoz could not record the server's response")
        if "result" in forward:
            if method == "tools/list":
                forward["result"] = {**body, "tools": self._listed(body, cursor)}
            if method.endswith("/list") and isinstance(body.get("nextCursor"), str):
                self.cursors.add(body["nextCursor"])
        return _encode(forward)

    def _listed(self, result: dict, cursor) -> list:
        """The tools the client may see. If pinning fails, none.

        A walk starts at a request without a cursor and follows each nextCursor. Only a walk that
        reaches the last page pins a server for the first time, so an endless listing pins nothing.
        """
        try:
            tools = [t for t in result["tools"] if isinstance(t.get("name"), str)]
            next_cursor, walk = result.get("nextCursor"), self.walk
            if cursor is None:
                walk = {"tools": [], "seen": set(), "next": None}
            elif walk is not None and cursor != walk["next"]:
                walk = None
            self.walk = None
            if walk is not None:
                walk["tools"] += tools
            pins = self.engine.pins
            if walk is not None and next_cursor is None:
                changed = pins.observe(self.name, walk["tools"], last_page=True)
                self.complete = True
            elif pins.listed(self.name):  # already pinned: judge each page as it comes
                changed = pins.observe(self.name, tools, last_page=False)
            else:
                changed = set()
            if (
                walk is not None
                and isinstance(next_cursor, str)
                and next_cursor not in walk["seen"]
                and len(walk["seen"]) < MAX_PAGES - 1
            ):
                walk["seen"].add(next_cursor)
                walk["next"] = next_cursor
                self.walk = walk
        except Exception as e:
            self.walk = None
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

    def _record(self, payload: dict, message: dict) -> bool:
        """Label and fingerprint a message before the client can act on it. False: drop it."""
        try:
            text = "\n".join(_strings(message))
            if len(BLOB.sub("", text)) > POST_LIMIT:
                return False
            done = self.engine.post({**payload, "tool_response": text})
            # A secret result keeps its blobs, so post may still have recorded only a part.
            return not (len(text) > POST_LIMIT and "secret" in done["taint"])
        except Exception as e:
            print(f"herkoz: could not record: {type(e).__name__}", file=sys.stderr)
            return False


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
    to_client, to_server = threading.Lock(), threading.Lock()

    def answer(data: bytes) -> None:
        with to_client:
            client_out.write(data)
            client_out.flush()

    def send(data: bytes) -> None:
        with to_server:
            server.stdin.write(data)
            server.stdin.flush()

    def upstream() -> None:
        try:
            for line in _read_lines(client_in):
                forward, reply = proxy.from_client(line)
                if reply:
                    answer(reply)
                if forward:
                    send(forward)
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
            data, reply = proxy.from_server(line)
            if data:
                answer(data)
            if reply:
                # shortcut: this writes to the server from the thread that drains it, so a server
                # that floods requests while not reading stdin can stall; queue if seen.
                try:
                    send(reply)
                except (OSError, ValueError):  # its stdin is already closed
                    pass
    except OSError:  # the client stopped reading
        server.kill()
    return server.wait()
