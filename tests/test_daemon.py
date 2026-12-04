import http.client
import json
import socket
import threading

import pytest

from herkoz.daemon import make_server

SECRET = "sk-live-DO-NOT-LOG-abc123"

PRE = {
    "session_id": "abc123",
    "transcript_path": "/tmp/t.jsonl",
    "cwd": "/tmp",
    "permission_mode": "default",
    "hook_event_name": "PreToolUse",
    "tool_name": "Bash",
    "tool_input": {"command": f"echo {SECRET}"},
    "tool_use_id": "toolu_01",
}
POST = {
    **PRE,
    "hook_event_name": "PostToolUse",
    "tool_response": {"stdout": SECRET, "stderr": ""},
    "duration_ms": 3,
}


@pytest.fixture
def daemon(tmp_path):
    audit = tmp_path / "audit.jsonl"
    server = make_server(port=0, audit_path=audit)
    t = threading.Thread(target=server.serve_forever, args=(0.002,), daemon=True)
    t.start()
    yield server.server_port, audit
    server.shutdown()
    server.server_close()


def post(port, path, body: bytes):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", path, body=body, headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, data


def test_benign_pre_makes_no_decision(daemon):
    port, _ = daemon
    assert post(port, "/pre", json.dumps(PRE).encode()) == (200, b"{}")


def test_pre_decision_has_documented_shape(daemon):
    port, _ = daemon
    status, data = post(port, "/pre", json.dumps({**PRE, "tool_name": "NewTool"}).encode())
    assert status == 200
    out = json.loads(data)["hookSpecificOutput"]
    assert out["hookEventName"] == "PreToolUse"
    assert out["permissionDecision"] == "ask"
    assert isinstance(out["permissionDecisionReason"], str)


def test_post_is_noop(daemon):
    port, _ = daemon
    status, data = post(port, "/post", json.dumps(POST).encode())
    assert status == 200
    assert json.loads(data) == {}


def test_unknown_path_is_404(daemon):
    port, _ = daemon
    status, _ = post(port, "/nope", b"{}")
    assert status == 404


def test_audit_line_written_without_raw_tool_data(daemon):
    port, audit = daemon
    post(port, "/pre", json.dumps(PRE).encode())
    post(port, "/post", json.dumps(POST).encode())
    text = audit.read_text()
    assert SECRET not in text
    lines = [json.loads(line) for line in text.splitlines()]
    assert [r["event"] for r in lines] == ["PreToolUse", "PostToolUse"]
    assert [r["decision"] for r in lines] == ["pass", None]
    for r in lines:
        base = {"ts", "event", "session_id", "tool_name", "decision", "latency_us", "taint"}
        assert set(r) - {"rule", "sinks"} == base
        assert r["session_id"] == "abc123" and r["tool_name"] == "Bash"
        assert r["latency_us"] >= 0


HOST = b"Host: 127.0.0.1\r\n"


@pytest.mark.parametrize(
    "request_bytes",
    [
        b"POST /pre HTTP/1.1\r\n" + HOST + b"X: y\r\n" * 120 + b"\r\n",  # 431
        b"POST /pre HTTP/1.1\r\n" + HOST + b"X: " + b"y" * 70_000 + b"\r\n\r\n",  # 431
        b"PUT /pre HTTP/1.1\r\n" + HOST + b"\r\n",  # 501
        b"POST /pre?" + b"y" * 70_000 + b" HTTP/1.1\r\n" + HOST + b"\r\n",  # 414
        b"POST /pre HTTP/9.9\r\n" + HOST + b"\r\n",
        b"POST /pre\r\n\r\n",
        b"GET /pre\r\n\r\n",
    ],
)
def test_refusals_by_http_server_are_never_a_2xx_without_a_decision(daemon, request_bytes):
    """The plugin's onFailure block covers a non-2xx; a silent 2xx would let the call run."""
    port, _ = daemon
    got = b""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(request_bytes)
        s.shutdown(socket.SHUT_WR)
        try:
            while chunk := s.recv(65536):
                got += chunk
        except ConnectionResetError:
            pass
    status = got.split(b"\r\n", 1)[0].split()
    ok = len(status) > 1 and status[0].startswith(b"HTTP/") and status[1].startswith(b"2")
    assert not ok or b'"permissionDecision": "ask"' in got
