"""herkozd: local HTTP daemon receiving Claude Code PreToolUse / PostToolUse hooks.

M3 skeleton: pass-through decisions plus a JSONL audit log.

Hook contract (https://code.claude.com/docs/en/hooks, checked 2026-11-30):
- `type: "http"` hooks POST the hook's JSON input with Content-Type application/json and read
  a 2xx JSON body using the same output schema as command hooks. Empty 2xx body = no-op.
- Input fields used: session_id, hook_event_name, tool_name, tool_use_id. Also present but
  never logged: transcript_path, cwd, permission_mode, tool_input, tool_response (PostToolUse),
  duration_ms (PostToolUse).
- PreToolUse output: {"hookSpecificOutput": {"hookEventName": "PreToolUse",
  "permissionDecision": "allow"|"deny"|"ask"|"defer", "permissionDecisionReason": str}}.
- PostToolUse no-op: {}.
"""

import json
import os
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DEFAULT_PORT = 8787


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

    def do_POST(self):
        t0 = time.perf_counter_ns()
        if self.path not in ("/pre", "/post"):
            self._reply(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError("hook input must be a JSON object")
        except ValueError:  # JSONDecodeError and UnicodeDecodeError are ValueErrors
            self.close_connection = True  # body may be partly unread; don't reuse the stream
            self._reply(400, {"error": "invalid JSON"})
            return

        if self.path == "/pre":
            decision = "allow"
            body = pre_decision(decision, "herkoz M3 pass-through")
        else:
            decision = None
            body = {}

        # Never log tool_input / tool_response: they may contain secrets.
        self.server.audit.write(
            {
                "ts": datetime.now(UTC).isoformat(),
                "event": payload.get("hook_event_name"),
                "session_id": payload.get("session_id"),
                "tool_name": payload.get("tool_name"),
                "decision": decision,
                "latency_us": (time.perf_counter_ns() - t0) // 1000,
            }
        )
        self._reply(200, body)


class HerkozServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int, audit_path: Path):
        self.audit = AuditLog(audit_path)
        super().__init__(("127.0.0.1", port), Handler)

    def server_close(self):
        super().server_close()
        self.audit.close()


def make_server(port: int | None = None, audit_path: Path | None = None) -> HerkozServer:
    if port is None:
        port = int(os.environ.get("HERKOZ_PORT", DEFAULT_PORT))
    if audit_path is None:
        audit_path = Path(
            os.environ.get("HERKOZ_AUDIT_LOG", Path.home() / ".herkoz" / "audit.jsonl")
        )
    return HerkozServer(port, audit_path)


def main() -> None:
    server = make_server()
    print(f"herkozd listening on http://127.0.0.1:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
