import http.client
import json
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
