"""M6: plugin files, herkoz CLI against a fake `claude`, daemon health and request origin checks."""

import http.client
import http.server
import json
import os
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from herkoz import cli
from herkoz import daemon as daemon_mod
from herkoz.daemon import build_id, make_server

ROOT = Path(__file__).resolve().parents[1]
PRE = {
    "session_id": "s1",
    "cwd": "/tmp",
    "hook_event_name": "PreToolUse",
    "tool_name": "Bash",
    "tool_input": {"command": "echo hello"},
    "tool_use_id": "t1",
}
FAKE_CLAUDE = """#!/bin/sh
# State lives in $FAKE: files version, market (path), plugin (true|false), fail (a subcommand).
echo "$*" >> "$FAKE/calls"
[ -f "$FAKE/fail" ] && [ "$(cat "$FAKE/fail")" = "$*" ] && { echo boom >&2; exit 1; }
case "$*" in
  --version) cat "$FAKE/version" ;;
  "plugin list --json")
    on=$(cat "$FAKE/plugin" 2>/dev/null) || { echo "[]"; exit 0; }
    echo "[{\\"id\\":\\"herkoz@herkoz\\",\\"enabled\\":$on}]" ;;
  "plugin marketplace list --json")
    dir=$(cat "$FAKE/market" 2>/dev/null) || { echo "[]"; exit 0; }
    echo "[{\\"name\\":\\"herkoz\\",\\"path\\":\\"$dir\\"}]" ;;
  "plugin marketplace add "*) echo "$4" > "$FAKE/market" ;;
  "plugin install "*) [ -f "$FAKE/plugin" ] || echo true > "$FAKE/plugin" ;;
  "plugin enable "*) echo true > "$FAKE/plugin" ;;
  "plugin uninstall "*) rm "$FAKE/plugin" ;;
  "plugin marketplace remove "*) rm "$FAKE/market" ;;
  *) exit 9 ;;
esac
"""


def serve(server):
    threading.Thread(target=server.serve_forever, args=(0.002,), daemon=True).start()
    return server


@pytest.fixture
def server(tmp_path):
    s = serve(make_server(0, tmp_path / "state" / "audit.jsonl"))
    yield s
    s.shutdown()
    s.server_close()


@pytest.fixture
def fake(tmp_path, monkeypatch):
    d = tmp_path / "fake"
    d.mkdir()
    exe = d / "claude"
    exe.write_text(FAKE_CLAUDE)
    exe.chmod(0o755)
    (d / "version").write_text("2.1.335 (Claude Code)\n")
    monkeypatch.setenv("FAKE", str(d))
    monkeypatch.setenv("PATH", f"{d}:{os.environ['PATH']}")
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".herkoz").mkdir()
    return d


def request(server, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
    conn.putrequest(method, path, skip_host=headers is not None)
    for k, v in headers or []:
        conn.putheader(k, v)
    data = json.dumps(body).encode() if body is not None else b""
    conn.putheader("Content-Length", str(len(data)))
    conn.endheaders(data)
    resp = conn.getresponse()
    out = resp.status, json.loads(resp.read())
    conn.close()
    return out


def audit_text(server):
    return Path(server.audit._f.name).read_text()


# ---------------------------------------------------------------- plugin files


def test_manifest_and_marketplace_agree():
    plugin = json.loads((ROOT / "plugin/.claude-plugin/plugin.json").read_text())
    market = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text())
    assert plugin["name"] == "herkoz" and market["name"] == cli.MARKETPLACE
    [entry] = market["plugins"]
    assert f"{entry['name']}@{market['name']}" == cli.PLUGIN
    assert (ROOT / entry["source"]).resolve() == ROOT / "plugin"


def test_hooks_cover_every_tool_and_pre_fails_closed():
    hooks = json.loads((ROOT / "plugin/hooks/hooks.json").read_text())["hooks"]
    assert set(hooks) == {"SessionStart", "PreToolUse", "PostToolUse", "PostToolUseFailure"}
    for event, path in (
        ("PreToolUse", "pre"),
        ("PostToolUse", "post"),
        ("PostToolUseFailure", "post"),
    ):
        [group] = hooks[event]
        [hook] = group["hooks"]
        assert group["matcher"] == "*"
        assert hook["type"] == "http"
        assert hook["url"] == f"http://127.0.0.1:{cli.DEFAULT_PORT}/{path}"
        assert 0 < hook["timeout"] <= 10
    assert hooks["PreToolUse"][0]["hooks"][0]["onFailure"] == "block"
    [start] = hooks["SessionStart"][0]["hooks"]
    assert start["type"] == "command" and start["command"].endswith('/.herkoz/herkoz" start')


def test_skill_has_frontmatter():
    text = (ROOT / "plugin/skills/herkoz/SKILL.md").read_text()
    assert text.startswith("---\nname: herkoz\ndescription: ")


# ---------------------------------------------------------------- daemon


def test_health_identifies_herkoz_and_leaks_nothing(server):
    request(server, "POST", "/pre", PRE)
    assert request(server, "GET", "/health") == (
        200,
        {"service": "herkozd", "pid": os.getpid(), "build": server.build},
    )
    assert request(server, "GET", "/audit")[0] == 404


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.1:8787", "localhost:1", "[::1]:8787"])
def test_loopback_host_is_accepted(server, host):
    assert request(server, "POST", "/pre", PRE, [("Host", host)]) == (200, {})


@pytest.mark.parametrize(
    "headers",
    [
        [],
        [("Host", "")],
        [("Host", "evil.example")],
        [("Host", "127.0.0.1.evil.example:8787")],
        [("Host", "127.0.0.1@evil.example")],
        [("Host", "localhost.evil.example")],
        [("Host", "127.0.0.1"), ("Host", "evil.example")],
        [("Host", "127.0.0.1"), ("Origin", "https://evil.example")],
        [("Host", "127.0.0.1"), ("Origin", "null")],
        [("Host", "127.0.0.1"), ("Origin", "http://127.0.0.1:8787")],
        [("Host", "127.0.0.1"), ("Origin", "")],
    ],
)
def test_web_page_and_dns_rebinding_requests_are_rejected(server, headers):
    for method, path, body in (
        ("POST", "/pre", PRE),
        ("POST", "/post", PRE),
        ("GET", "/health", None),
    ):
        status, data = request(server, method, path, body, headers)
        if path == "/pre":
            assert status == 200 and data["hookSpecificOutput"]["permissionDecision"] == "ask"
        else:
            assert (status, data) == (403, {"error": "forbidden"})
    assert audit_text(server) == ""  # nothing was processed
    assert server.degraded == set()


def test_second_daemon_on_the_port_refuses_to_start(server, tmp_path):
    with pytest.raises(OSError):
        make_server(server.server_port, tmp_path / "other" / "audit.jsonl")
    assert cli.health(server.server_port)


# ---------------------------------------------------------------- start / stop


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_start_when_down_then_up_then_stop(fake, tmp_path, monkeypatch):
    # A project's env must not choose the policy: this one is invalid, so it would stop the start.
    monkeypatch.setenv("HERKOZ_POLICY", "/nonexistent.yaml")
    monkeypatch.setenv("HERKOZ_AUDIT_LOG", str(tmp_path / "elsewhere.jsonl"))
    port = free_port()
    cli.start(port)
    pid = cli.health(port)["pid"]
    try:
        cli.start(port)  # already up: same process
        assert cli.health(port)["pid"] == pid
        cli.verify(port)
        assert (tmp_path / ".herkoz" / "audit.jsonl").exists()
        assert not (tmp_path / "elsewhere.jsonl").exists()
        assert cli.stop(port)
    except BaseException:
        os.kill(pid, signal.SIGKILL)
        raise
    os.waitpid(pid, 0)
    assert cli.health(port) is None
    assert cli.stop(port) is False


class Impostor(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    do_POST = do_GET


@pytest.fixture
def impostor():
    s = serve(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Impostor))
    yield s.server_port
    s.shutdown()
    s.server_close()


def test_port_held_by_another_program_is_an_error(fake, impostor, monkeypatch):
    monkeypatch.setattr(cli, "START_TIMEOUT", 0.05)
    assert cli.health(impostor) is None
    with pytest.raises(cli.Failure, match="did not start"):
        cli.start(impostor)
    with pytest.raises(cli.Failure, match="did not stop a test call"):
        cli.verify(impostor)


@pytest.mark.parametrize("pid", [None, 0, 1, -1, "5", 2**22 + 12345])
def test_stop_never_signals_an_unverified_process(monkeypatch, pid):
    monkeypatch.setattr(cli, "health", lambda port: {"service": "herkozd", "pid": pid})
    monkeypatch.setattr(os, "kill", lambda *a: pytest.fail("signalled"))
    with pytest.raises(cli.Failure):
        cli.stop(1)


# ---------------------------------------------------------------- init / status / audit


def test_init_fresh_rerun_and_uninstall(fake, server, tmp_path, monkeypatch, capsys):
    link = tmp_path / ".herkoz" / "herkoz"
    for _ in range(2):
        cli.init(server.server_port)
        assert (fake / "market").read_text().strip() == str(ROOT)
        assert (fake / "plugin").read_text().strip() == "true"
        assert link.is_symlink() and link.exists()
    assert cli.status(server.server_port) == 0
    (fake / "plugin").write_text("false")  # disabled by the user, then init again
    assert cli.status(server.server_port) == 1
    cli.init(server.server_port)
    assert cli.status(server.server_port) == 0

    stopped = []
    monkeypatch.setattr(cli, "stop", stopped.append)
    for _ in range(2):
        cli.uninstall(server.server_port)
        assert not (fake / "market").exists() and not (fake / "plugin").exists()
        assert not link.is_symlink()
    assert stopped == [server.server_port] * 2
    assert cli.status(server.server_port) == 1
    assert "not installed" in capsys.readouterr().out


@pytest.mark.parametrize("version", ["2.1.294 (Claude Code)", "1.9.999", "", "nonsense"])
def test_init_refuses_claude_that_would_fail_open(fake, server, version):
    (fake / "version").write_text(version)
    with pytest.raises(cli.Failure, match="2.1.295"):
        cli.init(server.server_port)
    assert (fake / "calls").read_text() == "--version\n"


def test_init_accepts_the_minimum_version(fake):
    (fake / "version").write_text("2.1.295 (Claude Code)")
    cli.check_version()


@pytest.mark.parametrize(
    "step", [f"plugin marketplace add {ROOT}", "plugin install herkoz@herkoz", "plugin list --json"]
)
def test_init_reports_a_failed_step(fake, server, step, monkeypatch, capsys):
    (fake / "fail").write_text(step)
    monkeypatch.setattr(cli, "start", lambda port: None)
    with pytest.raises(cli.Failure, match="boom"):
        cli.init(server.server_port)
    assert "is installed" not in capsys.readouterr().out


def test_init_does_not_install_when_the_daemon_passes_everything(fake, impostor, monkeypatch):
    monkeypatch.setattr(cli, "start", lambda port: None)
    with pytest.raises(cli.Failure):
        cli.init(impostor)
    assert "install" not in (fake / "calls").read_text()


def test_init_refuses_a_marketplace_from_elsewhere(fake, server):
    (fake / "market").write_text("/somewhere/else")
    with pytest.raises(cli.Failure, match="somewhere"):
        cli.init(server.server_port)
    assert not (fake / "plugin").exists()


def test_failed_uninstall_keeps_the_daemon_up(fake, server, monkeypatch):
    cli.init(server.server_port)
    (fake / "fail").write_text("plugin uninstall herkoz@herkoz")
    monkeypatch.setattr(cli, "stop", lambda port: pytest.fail("stopped"))
    with pytest.raises(cli.Failure):
        cli.uninstall(server.server_port)
    assert (Path(os.environ["HOME"]) / ".herkoz" / "herkoz").is_symlink()


def test_missing_claude_is_an_error_not_a_traceback(fake, monkeypatch, capsys):
    monkeypatch.setenv("PATH", "/nonexistent")
    assert cli.main(["init"]) == 1
    assert "not on PATH" in capsys.readouterr().err


def test_audit_prints_last_lines_without_control_characters(fake, capsys):
    log = Path(os.environ["HOME"]) / ".herkoz" / "audit.jsonl"
    assert cli.main(["audit"]) == 1  # no log yet
    log.write_text('{"n":1}\n{"tool_name":"\\u001b[2J"}\nbad \x1b[2J\n')
    assert cli.main(["audit", "-n", "2"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert len(out.splitlines()) == 2


def test_start_gives_up_quickly_when_the_daemon_dies(fake, monkeypatch):
    monkeypatch.setattr(cli, "DAEMON", "raise SystemExit(3)")
    monkeypatch.setattr(cli, "START_TIMEOUT", 0.2)
    t0 = time.monotonic()
    with pytest.raises(cli.Failure):
        cli.start(free_port())
    assert time.monotonic() - t0 < 5


# ---------------------------------------------------------------- review regressions


def raw(server, head, body=b""):
    with socket.create_connection(("127.0.0.1", server.server_port), timeout=5) as s:
        s.sendall(head + b"Content-Length: %d\r\n\r\n" % len(body) + body)
        resp = http.client.HTTPResponse(s)
        resp.begin()
        return resp.status, json.loads(resp.read())


@pytest.mark.parametrize(
    "line", [b"Origin : x", b"Origin\t: x", b" Origin: x", b"Origin", b"O\x00: x"]
)
@pytest.mark.parametrize("first", [True, False])
def test_origin_with_space_before_colon_is_rejected(server, line, first):
    lines = [line, b"Host: 127.0.0.1"] if first else [b"Host: 127.0.0.1", line]
    body = json.dumps({**PRE, "tool_response": "x"}).encode()
    for path in (b"/pre", b"/post"):
        head = b"POST " + path + b" HTTP/1.1\r\n" + b"\r\n".join(lines) + b"\r\n"
        status, data = raw(server, head, body)
        if path == b"/pre":
            assert status == 200 and data["hookSpecificOutput"]["permissionDecision"] == "ask"
        else:
            assert status == 403
    assert audit_text(server) == "" and server.degraded == set()


@pytest.mark.parametrize("path", ["/pre/", "/pre?x=1", "/pre/x"])
def test_misspelled_pre_path_asks_instead_of_404(server, path):
    status, data = request(server, "POST", path, PRE)
    assert status == 200 and data["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_init_creates_state_dir_when_daemon_is_already_up(fake, server, tmp_path):
    (tmp_path / ".herkoz").rmdir()
    cli.init(server.server_port)
    assert (tmp_path / ".herkoz" / "herkoz").is_symlink()


def test_launcher_that_is_not_a_link_is_never_removed(fake, server, tmp_path):
    cli.init(server.server_port)
    mine = tmp_path / ".herkoz" / "herkoz"
    mine.unlink()
    mine.write_text("user file")
    (fake / "calls").unlink()
    for step in (cli.init, cli.uninstall):
        with pytest.raises(cli.Failure, match="not a link"):
            step(server.server_port)
    assert mine.read_text() == "user file"
    assert (fake / "plugin").exists() and (fake / "market").exists()


@pytest.mark.parametrize("market", ["/somewhere/else", None])
def test_uninstall_refuses_a_plugin_from_another_checkout(fake, monkeypatch, market):
    (fake / "plugin").write_text("true")
    if market:
        (fake / "market").write_text(market)
    monkeypatch.setattr(cli, "stop", lambda port: pytest.fail("stopped"))
    with pytest.raises(cli.Failure):
        cli.uninstall(1)
    assert (fake / "plugin").exists() and (fake / "market").exists() is bool(market)


def test_launcher_ignores_planted_modules(fake, tmp_path):
    cli.write_launcher()
    bad = tmp_path / "bad"
    bad.mkdir()
    for name in ("argparse", "sitecustomize", "herkoz"):
        (bad / f"{name}.py").write_text(f"open({str(bad / 'ran')!r}, 'w')\n")
    p = subprocess.run(
        [cli.launcher(), "audit", "--help"],
        env={**os.environ, "PYTHONPATH": str(bad)},
        cwd=bad,
        capture_output=True,
        text=True,
    )
    assert p.returncode == 0 and p.stdout.startswith("usage: herkoz audit")
    assert not (bad / "ran").exists()


def test_daemon_with_other_code_or_policy_is_not_adopted(fake, tmp_path, capsys):
    other = tmp_path / "policy.yaml"
    other.write_text('default: ask\nrules:\n  - {id: all, when: {tools: ["*"]}, decision: pass}\n')
    s = serve(make_server(0, tmp_path / "state" / "audit.jsonl", other))
    try:
        for step in (cli.start, cli.init):
            with pytest.raises(cli.Failure, match="another policy"):
                step(s.server_port)
        assert "install herkoz" not in (fake / "calls").read_text()
        (fake / "plugin").write_text("true")  # so only the daemon can make status fail
        assert cli.status(s.server_port) == 1
        out = capsys.readouterr().out
        assert "another policy" in out and "plugin: enabled" in out
    finally:
        s.shutdown()
        s.server_close()


def test_daemon_without_a_build_is_not_adopted(fake, monkeypatch):
    monkeypatch.setattr(cli, "health", lambda port: {"service": "herkozd", "pid": 5})
    with pytest.raises(cli.Failure, match="other code"):
        cli.start(1)


@pytest.mark.parametrize("target", ["mytool", "gone"])  # an existing and a dangling user link
def test_uninstall_removed_any_symlink_at_the_launcher_path(fake, tmp_path, monkeypatch, target):
    (tmp_path / "mytool").write_text("mine")
    link = tmp_path / ".herkoz" / "herkoz"
    link.symlink_to(tmp_path / target)
    monkeypatch.setattr(cli, "stop", lambda port: pytest.fail("stopped"))
    for step in (cli.init, cli.uninstall):
        with pytest.raises(cli.Failure, match="not a link"):
            step(1)
    assert link.is_symlink() and os.readlink(link) == str(tmp_path / target)


def test_launcher_was_missing_while_it_was_rewritten(fake, monkeypatch):
    cli.write_launcher()
    present = []

    def spying(real):
        def spy(self, *a, **kw):
            out = real(self, *a, **kw)
            present.append(os.access(cli.launcher(), os.X_OK))  # False when missing
            return out

        return spy

    for name in ("unlink", "replace", "write_text", "chmod"):
        monkeypatch.setattr(Path, name, spying(getattr(Path, name)))
    cli.write_launcher()
    assert present and all(present)


def test_build_ignored_code_changes_and_broke_on_lock_files(tmp_path, monkeypatch):
    package = tmp_path / "pkg"
    (package / "daemon").mkdir(parents=True)
    code = package / "daemon" / "__init__.py"
    code.write_text("A = 1")
    rules = tmp_path / "policy.yaml"
    rules.write_text("rules")
    monkeypatch.setattr(daemon_mod, "__file__", str(code))
    first = build_id(rules)
    (package / ".#x.py").symlink_to("user@host.123")  # an Emacs lock file dangles
    (package / ".hidden.py").write_text("x")
    assert build_id(rules) == first
    code.write_text("A = 2")
    assert build_id(rules) != first


@pytest.mark.parametrize("running, said", [(True, "stopped"), (False, "was not running")])
def test_stop_subcommand_was_untested(monkeypatch, capsys, running, said):
    calls = []
    monkeypatch.setattr(cli, "stop", lambda: calls.append(1) or running)
    assert cli.main(["stop"]) == 0
    assert calls == [1] and said in capsys.readouterr().out


def test_headers_ended_early_by_a_bare_cr_hid_an_origin(server):
    """A bare CR ends header parsing without a defect: what follows must not be ignored."""
    lines = b"Host: 127.0.0.1\r\r\nOrigin: https://evil.example\r\n"
    status, data = raw(server, b"POST /pre HTTP/1.1\r\n" + lines, json.dumps(PRE).encode())
    assert status == 200 and data["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert audit_text(server) == ""


@pytest.mark.parametrize("line", [b"POST /nope", b"GET /nope", b"GET /health"])
def test_unread_body_was_parsed_as_the_next_request(server, line):
    inner = b"POST /post HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}"
    head = line + b" HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %d\r\n\r\n" % len(inner)
    with socket.create_connection(("127.0.0.1", server.server_port), timeout=5) as s:
        s.sendall(head + inner)
        s.shutdown(socket.SHUT_WR)
        got = b""
        while chunk := s.recv(65536):
            got += chunk
    assert got.count(b"HTTP/1.1 ") == 1
    assert audit_text(server) == "" and server.degraded == set()
