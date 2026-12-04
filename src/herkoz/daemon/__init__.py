"""herkozd: local HTTP daemon receiving Claude Code PreToolUse / PostToolUse hooks.

/pre decides from taint hits, sinks and policy; /post labels the result and records fingerprints.
A benign call gets an empty object (no decision), so Claude Code's own prompts still apply. A
failure while handling POST /pre, or a request this module rejects on a /pre path, answers 2xx
`ask`. Other replies are not 2xx: what http.server refuses itself (414, 431, 501, or a reply with
no status line to a request with no HTTP version), GET, and spellings such as /PRE. For those the
plugin relies on PreToolUse `onFailure: "block"`.

Hook contract (https://code.claude.com/docs/en/hooks, checked 2026-12-03):
- `type: "http"` hooks POST the hook's JSON input with Content-Type application/json and read
  a 2xx JSON body using the same output schema as command hooks. Empty 2xx body = no-op.
- Input fields used: session_id, hook_event_name, tool_name, tool_use_id, cwd, tool_input,
  tool_response (PostToolUse), error (string, PostToolUseFailure). The last four are never logged.
- PreToolUse output: {"hookSpecificOutput": {"hookEventName": "PreToolUse",
  "permissionDecision": "allow"|"deny"|"ask"|"defer", "permissionDecisionReason": str}}.
- PostToolUse no-op: {}.

Observed in one session on Claude Code 2.1.335, 2026-12-03 (key names and types only):
- `*` and a missing matcher both fired for every tool seen: Read, Edit, Write, Bash, Agent,
  ToolSearch. Not observed: WebFetch, WebSearch, MCP tools.
- Subagent calls fire the same hooks with the parent session_id plus agent_id / agent_type.
- Requests carry Host and no Origin.
- tool_response: Read {type, file: {filePath, content, numLines, startLine, totalLines}};
  Bash {stdout, stderr, interrupted, isImage, noOutputExpected}; Write and Edit repeat file text
  (content / originalFile / structuredPatch); Agent {content: [{type, text}], prompt, ...}.
- PostToolUseFailure has `error` (string) and is_interrupt, and no tool_response.
"""

import hashlib
import json
import os
import re
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from herkoz import policy
from herkoz.fingerprint import args_text, extract
from herkoz.labeller import SECRET, TRUSTED, UNTRUSTED, Label, label
from herkoz.pinning import PinStore
from herkoz.sinks import PATH_FIELDS, UNKNOWN, analyse
from herkoz.store import TaintStore

SERVICE = "herkozd"
DEFAULT_PORT = 8787
MAX_BODY = 64 * 1024 * 1024  # bytes read from the socket at all
PRE_LIMIT = 128 * 1024  # characters of arguments checked; more -> ask
POST_LIMIT = 256 * 1024  # characters of a result recorded; more -> session degraded
BLOB = re.compile(
    r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{10000,}+={0,2}"
)  # an image in a non-secret result
LOOPBACK_HOST = re.compile(r"(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?", re.I)
ALL_SESSIONS = ""  # degraded mark used when the session of a bad /post is unknown


def build_id(policy_path: Path) -> str:
    """Identifies code plus policy, so a daemon running something else is not adopted."""
    h = hashlib.sha256()
    # Hidden names are editor lock files: not importable, and they may dangle.
    # shortcut: hashed at server start, not at import, so an edit in that instant goes unseen.
    code = sorted(
        p
        for p in Path(__file__).resolve().parents[1].rglob("*.py")
        if p.is_file() and not p.name.startswith(".")
    )
    for path in [*code, policy_path]:
        h.update(hashlib.sha256(Path(path).read_bytes()).digest())
    return h.hexdigest()[:16]


def _hook(path: str) -> str:
    """`pre` or `post` when the first path segment is exactly that (`/pre/`, `/pre?x`, `/pre/x`)."""
    first = path.lstrip("/").replace("?", "/").split("/")[0]
    return first if first in ("pre", "post") else ""


def pre_decision(decision: str, reason: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }


class AuditLog:
    """Append-only JSONL; one open handle, one flushed line per request."""

    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._f = path.open("a", encoding="utf-8")
        self._lock = threading.Lock()

    def write(self, record: dict) -> None:
        line = json.dumps(record, separators=(",", ":")) + "\n"
        with self._lock:
            self._f.write(line)
            self._f.flush()

    def close(self) -> None:
        with self._lock:
            self._f.close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive
    disable_nagle_algorithm = True
    server: "HerkozServer"

    def log_message(self, format, *args):  # silence per-request stderr noise
        pass

    def _reply(self, status: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _payload(self) -> dict:
        keep, self.close_connection = self.close_connection, True  # body may stay partly unread
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 <= length <= MAX_BODY:
            raise ValueError("bad body size")
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            raise ValueError("chunked body")
        body = self.rfile.read(length)
        self.close_connection = keep
        payload = json.loads(body)
        if not isinstance(payload, dict):
            raise ValueError("hook input must be a JSON object")
        return payload

    def _drain(self) -> None:
        """Discard an unread body: closing on it resets the client, which then fails open."""
        self.connection.settimeout(0.2)
        deadline = time.monotonic() + 5
        try:
            while time.monotonic() < deadline and self.rfile.read1(65536):
                pass
        except OSError:  # nothing more is coming
            pass

    def _local(self) -> bool:
        """False for a web page (Origin) or a rebound DNS name (Host): neither is a hook."""
        hosts = self.headers.get_all("Host") or []
        return (
            "Origin" not in self.headers
            # A malformed line such as `Origin : x` ends header parsing: judge nothing after it.
            and not self.headers.defects
            and not self.headers.get_payload()
            and len(hosts) == 1
            and LOOPBACK_HOST.fullmatch(hosts[0].strip()) is not None
        )

    def _reject(self) -> None:
        self.close_connection = True  # the body is never read
        if _hook(self.path) == "pre":  # a non-2xx reply may let the call through
            self._reply(200, pre_decision("ask", "herkoz rejected this request"))
        else:
            self._reply(403, {"error": "forbidden"})
        if self.command == "POST":
            self._drain()

    def _not_found(self) -> None:
        # The body is unread: on an open connection it would be parsed as the next request.
        self.close_connection = True
        self._reply(404, {"error": "not found"})
        self._drain()

    def do_GET(self):
        self.close_connection = True  # a GET body is never read either
        if not self._local():
            self._reject()
        elif self.path != "/health":
            self._not_found()
        else:
            self._reply(200, {"service": SERVICE, "pid": os.getpid(), "build": self.server.build})

    def do_POST(self):
        t0 = time.perf_counter_ns()
        if not self._local():
            self._reject()
            return
        if self.path not in ("/pre", "/post"):
            if _hook(self.path) == "pre":
                self._reject()
                return
            self._not_found()
            return
        payload, keep = {}, self.close_connection
        try:
            payload = self._payload()
            result = (self.server.pre if self.path == "/pre" else self.server.post)(payload)
        except Exception as e:  # fail closed; only the type is logged, a message may hold input
            result = {"decision": None, "error": type(e).__name__}
            if self.close_connection and not keep:
                self._drain()
            if self.path == "/pre":
                result |= {"decision": "ask", "reason": "herkoz could not check this call"}
            else:
                sid = payload.get("session_id")
                self.server.degrade(sid if isinstance(sid, str) else ALL_SESSIONS)
        reason, decision = result.pop("reason", ""), result["decision"]
        body = {} if decision in (None, "pass") else pre_decision(decision, reason)

        # Never log tool_input / tool_response: they may contain secrets.
        try:
            self.server.audit.write(
                {
                    "ts": datetime.now(UTC).isoformat(),
                    "event": payload.get("hook_event_name"),
                    "session_id": payload.get("session_id"),
                    "tool_name": payload.get("tool_name"),
                    **result,
                    "latency_us": (time.perf_counter_ns() - t0) // 1000,
                }
            )
        except Exception:  # an unlogged decision must not let a call through
            if decision in ("allow", "pass"):
                body = pre_decision("ask", "herkoz could not write its audit log")
        self._reply(200, body)


def _fields(payload: dict) -> tuple[str, str, dict, str]:
    sid, tool = payload.get("session_id"), payload.get("tool_name")
    tool_input, cwd = payload.get("tool_input"), payload.get("cwd")
    if not (isinstance(sid, str) and sid and isinstance(tool, str) and tool):
        raise ValueError("missing session_id or tool_name")
    if not (isinstance(tool_input, dict) and isinstance(cwd, str) and cwd.startswith("/")):
        raise ValueError("missing tool_input or cwd")
    return sid, tool, tool_input, cwd


class Engine:
    """The decision core without HTTP: policy, taint store and degraded sessions."""

    def __init__(self, db_path: Path, policy_path: Path, pinning: bool = False):
        self.policy = policy.load(policy_path)  # invalid policy: refuse to start
        self.store = TaintStore(str(db_path))
        # Only the proxy sees tool listings, so a damaged pins.db cannot stop the daemon.
        self.pins = PinStore(db_path.with_name("pins.db")) if pinning else None
        self.degraded: set[str] = set()  # kept in memory too, in case the store itself fails

    def degrade(self, session_id: str) -> None:
        self.degraded.add(session_id)
        if session_id == ALL_SESSIONS:  # memory only, so a restart clears it
            return
        try:
            self.store.mark_degraded(session_id)
        except Exception:  # the in-memory mark still holds
            pass

    def is_degraded(self, session_id: str) -> bool:
        marks = (session_id, ALL_SESSIONS)
        return not self.degraded.isdisjoint(marks) or self.store.is_degraded(session_id)

    def pre(self, payload: dict) -> dict:
        sid, tool, tool_input, cwd = _fields(payload)
        text = args_text(tool_input)
        if len(text) > PRE_LIMIT:
            return {"decision": "ask", "rule": "too-large", "reason": "herkoz: input too large"}
        hits = self.store.hits(sid, text)
        taint = {"secret" for h in hits if h.kind == "secret"}
        taint |= {"untrusted" for h in hits if h.kind != "secret" and h.trust != TRUSTED}
        try:
            found = analyse(tool, tool_input, cwd)
        except ValueError:  # too complex to analyse: assume the worst, so a secret still denies
            found = UNKNOWN
        server, _, name = tool.removeprefix("mcp__").partition("__")
        rule = self.policy.decide(
            policy.Call(
                tool=tool,
                args=text,
                taint=taint,
                sinks=set(found.sinks),
                denied=self.store.is_denied(sid, found.resources),
                degraded=self.is_degraded(sid),
                secret_path=found.secret_path,
                pin_changed=self.pins is not None
                and tool.startswith("mcp__")
                and self.pins.state(server, name) is True,
            )
        )
        if found is UNKNOWN and rule.decision != "deny":
            rule = policy.Rule("too-complex", {}, "ask", "the call is too complex to check")
        if rule.decision == "deny":
            try:
                self.store.deny(sid, found.to_deny)
            except Exception:  # still deny, and stop vouching for the rest of the session
                self.degrade(sid)
        return {
            "decision": rule.decision,
            "rule": rule.id,
            "sinks": sorted(found.sinks),
            "taint": sorted(taint),
            "reason": f"herkoz [{rule.id}]: {rule.reason}",
        }

    def post(self, payload: dict) -> dict:
        sid, tool, tool_input, cwd = _fields(payload)
        if "tool_response" not in payload and "error" not in payload:
            raise ValueError("no tool output")
        text = args_text([payload.get("tool_response"), payload.get("error")])
        if tool not in PATH_FIELDS and len(args_text(tool_input)) > PRE_LIMIT:
            raise ValueError("input too large")
        lab = label(tool, tool_input, cwd)
        untrusted = lab.trust == UNTRUSTED
        if lab.trust != SECRET and analyse(tool, tool_input, cwd).secret_path:
            lab = Label(f"{tool}:secret-path", SECRET)  # what /pre asks about, /post must track
        if lab.trust != SECRET:
            text = BLOB.sub("", text)
        if len(text) > POST_LIMIT:
            self.degrade(sid)
            text = text[:POST_LIMIT]
        fps = extract(text, lab.trust)
        if untrusted:  # a secret-looking argument must not hide untrusted URLs
            fps |= extract(text, UNTRUSTED)
        if lab.trust == TRUSTED:  # only its secrets matter to the policy
            fps = {f for f in fps if f.kind == "secret"}
        self.store.record(sid, str(payload.get("tool_use_id")), lab, fps)
        return {"decision": None, "taint": [lab.trust]}

    def close(self) -> None:
        self.store.close()
        if self.pins:
            self.pins.close()


class HerkozServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128  # default 5 resets bursts of parallel calls, which fails open

    def __init__(self, port: int, audit_path: Path, db_path: Path, policy_path: Path):
        self.build = build_id(policy_path)
        self.audit = AuditLog(audit_path)  # creates the state directory
        self.engine = Engine(db_path, policy_path)
        self.store, self.degraded = self.engine.store, self.engine.degraded
        self.pre, self.post = self.engine.pre, self.engine.post
        self.degrade = self.engine.degrade
        super().__init__(("127.0.0.1", port), Handler)

    def server_close(self):
        super().server_close()
        self.audit.close()
        self.engine.close()


def configured_policy() -> Path:
    """The policy file the daemon and the proxy both load."""
    return Path(os.environ.get("HERKOZ_POLICY", policy.DEFAULT))


def make_server(
    port: int | None = None, audit_path: Path | None = None, policy_path: Path | None = None
) -> HerkozServer:
    if port is None:
        port = int(os.environ.get("HERKOZ_PORT", DEFAULT_PORT))
    if audit_path is None:
        audit_path = Path(
            os.environ.get("HERKOZ_AUDIT_LOG", Path.home() / ".herkoz" / "audit.jsonl")
        )
    if policy_path is None:
        policy_path = configured_policy()
    return HerkozServer(port, audit_path, audit_path.with_name("taint.db"), policy_path)


def main() -> None:
    server = make_server()
    print(f"herkozd listening on http://127.0.0.1:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
