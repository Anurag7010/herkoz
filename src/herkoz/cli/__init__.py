"""herkoz CLI: init / init --uninstall, start, stop, status, audit, proxy, unpin, replay.

Claude Code's own settings are only ever changed through `claude plugin` commands. The plugin talks
to the fixed DEFAULT_PORT, so this CLI does too: HERKOZ_PORT only affects a hand-run `herkozd`.
"""

import argparse
import http.client
import json
import os
import re
import shlex
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

from herkoz import policy, proxy
from herkoz import replay as replaying
from herkoz.daemon import (
    DEFAULT_PORT,
    SERVICE,
    AuditLog,
    Engine,
    build_id,
    configured_policy,
)
from herkoz.pinning import PinStore

MIN_CLAUDE = (2, 1, 295)  # older versions ignore onFailure "block" and would fail open
PLUGIN, MARKETPLACE = "herkoz@herkoz", "herkoz"
LAUNCH = "herkoz-launch"  # the script the launcher link points at
ROOT = Path(__file__).resolve().parents[3]  # the checkout: its marketplace.json ships the plugin
RUN = "import sys; from herkoz.cli import main; sys.exit(main())"
DAEMON = "from herkoz.daemon import main; main()"
START_TIMEOUT = 10.0


class Failure(Exception):
    """A step failed; the message says what to do."""


def state_dir() -> Path:
    return Path.home() / ".herkoz"


def launcher() -> Path:
    """Stable path the plugin's SessionStart hook runs."""
    return state_dir() / "herkoz"


def _request(method: str, path: str, port: int, body: dict | None = None) -> dict | None:
    """The JSON object answered on the port, or None when nothing sensible answers."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request(method, path, body=None if body is None else json.dumps(body).encode())
        resp = conn.getresponse()
        data = json.loads(resp.read(65536))
        return data if resp.status == 200 and isinstance(data, dict) else None
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def health(port: int = DEFAULT_PORT) -> dict | None:
    found = _request("GET", "/health", port)
    return found if found and found.get("service") == SERVICE else None


def _check_launcher() -> None:
    link = launcher()
    # Only a link made by init is replaced or removed: any other file or link is the user's.
    ours = link.is_symlink() and Path(os.readlink(link)).name == LAUNCH
    if os.path.lexists(link) and not ours:
        raise Failure(f"{launcher()} is not a link made by herkoz; move it away first")


def write_launcher() -> None:
    _check_launcher()
    # -I must be on the command line: PYTHONPATH can replace modules Python loads at start-up.
    script = Path(sys.executable).with_name(LAUNCH)
    run = shlex.join([sys.executable, "-I", "-c", RUN])
    # Build aside and rename: a session starting meanwhile always finds a whole launcher.
    new = script.with_name(f"{LAUNCH}.new")
    new.write_text(f'#!/bin/sh\nexec {run} "$@"\n')
    new.chmod(0o755)
    new.replace(script)
    link = launcher().with_name("herkoz.new")
    link.unlink(missing_ok=True)
    link.symlink_to(script)
    link.replace(launcher())


def _current(found: dict, port: int) -> bool:
    if found.get("build") != build_id(policy.DEFAULT):
        raise Failure(
            f"the daemon on 127.0.0.1:{port} runs other code or another policy; "
            "stop it first (`herkoz stop`)"
        )
    return True


def start(port: int = DEFAULT_PORT) -> None:
    state_dir().mkdir(mode=0o700, exist_ok=True)
    if (found := health(port)) and _current(found, port):
        return
    # A project can set env vars for its session: it must not choose the policy or the log.
    env = {k: v for k, v in os.environ.items() if not k.startswith("HERKOZ_")}
    env["HERKOZ_PORT"] = str(port)
    with (state_dir() / "herkozd.log").open("ab") as log:
        proc = subprocess.Popen(  # -I: no PYTHONPATH or cwd imports
            [sys.executable, "-I", "-c", DAEMON],
            env=env,
            cwd="/",
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            start_new_session=True,
        )
    deadline = time.monotonic() + START_TIMEOUT
    while time.monotonic() < deadline:
        if (found := health(port)) and _current(
            found, port
        ):  # ours, or one a parallel session started first
            return
        if proc.poll() is not None:  # a parallel start may hold the port and still be coming up
            deadline = min(deadline, time.monotonic() + 1)
        time.sleep(0.05)
    proc.terminate()  # no-op if it already exited
    raise Failure(
        f"the daemon did not start on 127.0.0.1:{port} (port held by another program, or see "
        f"{state_dir() / 'herkozd.log'})"
    )


def stop(port: int = DEFAULT_PORT) -> bool:
    found = health(port)
    if not found:
        return False
    pid = found.get("pid")
    if not isinstance(pid, int) or pid <= 1:
        raise Failure("the daemon did not report a usable pid; stop it by hand")
    ps = subprocess.run(
        ["ps", "-ww", "-p", str(pid), "-o", "command="], capture_output=True, text=True
    )
    # Never signal a process only because a port answer named it.
    if "herkozd" not in ps.stdout and DAEMON not in ps.stdout:
        raise Failure(f"process {pid} is not herkozd; stop the daemon by hand")
    os.kill(pid, signal.SIGTERM)
    return True


def _claude(*args: str) -> str:
    try:
        p = subprocess.run(
            ["claude", *args],
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        raise Failure("the `claude` command is not on PATH") from None
    except subprocess.TimeoutExpired:
        raise Failure(f"`claude {' '.join(args)}` timed out") from None
    if p.returncode != 0:
        raise Failure(f"`claude {' '.join(args)}` failed: {(p.stderr or p.stdout).strip()}")
    return p.stdout


def _claude_list(*args: str) -> list[dict]:
    try:
        found = json.loads(_claude(*args, "list", "--json"))
    except ValueError:
        found = None
    if not isinstance(found, list):
        raise Failure(f"could not read `claude {' '.join(args)} list --json`")
    return [x for x in found if isinstance(x, dict)]


def _plugin() -> dict | None:
    return next((p for p in _claude_list("plugin") if p.get("id") == PLUGIN), None)


def _marketplace() -> dict | None:
    found = _claude_list("plugin", "marketplace")
    return next((m for m in found if m.get("name") == MARKETPLACE), None)


def _marketplace_is_ours() -> bool:
    found = _marketplace()
    if found and Path(str(found.get("path"))).resolve() != ROOT:
        raise Failure(
            f"marketplace '{MARKETPLACE}' points at {found.get('path')}, not this checkout; "
            "run `herkoz init --uninstall` there, or `claude plugin marketplace remove herkoz`"
        )
    return found is not None


def check_version() -> None:
    text = _claude("--version")
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", text)
    need = ".".join(map(str, MIN_CLAUDE))
    if not m:
        raise Failure(f"could not read the Claude Code version; {need} or later is required")
    if tuple(map(int, m.groups())) < MIN_CLAUDE:
        raise Failure(
            f"Claude Code {m.group(0)} is too old: {need} or later is required, because older "
            "versions let a call through when the daemon is down"
        )


def verify(port: int = DEFAULT_PORT) -> None:
    """One real decision: a call that names a secret file must not pass."""
    probe = {
        "session_id": "herkoz-init",
        "cwd": "/",
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {"file_path": "/credentials"},
        "tool_use_id": "herkoz-init",
    }
    out = (_request("POST", "/pre", port, probe) or {}).get("hookSpecificOutput")
    if not isinstance(out, dict) or out.get("permissionDecision") not in ("ask", "deny"):
        raise Failure("the daemon answered, but did not stop a test call")


def init(port: int = DEFAULT_PORT) -> None:
    check_version()
    if not (ROOT / ".claude-plugin" / "marketplace.json").is_file():
        raise Failure("no plugin found: run `uv run herkoz init` from a checkout of the repo")
    _marketplace_is_ours()
    _check_launcher()
    # Daemon before plugin: the plugin blocks every call while the daemon is down.
    start(port)
    verify(port)
    write_launcher()
    _claude("plugin", "marketplace", "add", str(ROOT))
    _claude("plugin", "install", PLUGIN)
    if not (_plugin() or {}).get("enabled"):
        _claude("plugin", "enable", PLUGIN)
    if not (_plugin() or {}).get("enabled"):
        raise Failure("the plugin is installed but not enabled")
    print("herkoz is installed. Start a new Claude Code session to use it.")
    print(f"If every call is blocked, the daemon is down: run `{launcher()} start`,")
    print("or turn herkoz off with `claude plugin disable herkoz@herkoz`.")


def uninstall(port: int = DEFAULT_PORT) -> None:
    ours, plugin = _marketplace_is_ours(), _plugin()
    if plugin and not ours:
        raise Failure(
            f"cannot tell where {PLUGIN} came from; run `claude plugin uninstall` by hand"
        )
    _check_launcher()
    # Plugin first: if this fails, the daemon must stay up.
    if plugin:
        _claude("plugin", "uninstall", PLUGIN)
    if ours:
        _claude("plugin", "marketplace", "remove", MARKETPLACE)
    launcher().unlink(missing_ok=True)
    stop(port)
    print(f"herkoz is removed. Logs and the taint database are kept in {state_dir()}.")


def status(port: int = DEFAULT_PORT) -> int:
    up = health(port)
    current = False
    try:
        current = bool(up) and _current(up, port)
        print(f"daemon: {'up on' if up else 'DOWN on'} 127.0.0.1:{port}")
    except Failure as e:
        print(f"daemon: {e}")
    try:
        plugin = _plugin()
        state = "not installed" if not plugin else "DISABLED"
        if plugin and plugin.get("enabled"):
            state = "enabled"
    except Failure as e:
        state = f"unknown ({e})"
    print(f"plugin: {state}")
    return 0 if current and state == "enabled" else 1


def run_proxy(name: str, command: list[str]) -> int:
    if not proxy.SERVER_NAME.fullmatch(name):
        raise Failure("--name takes letters, digits, - and single _, as in mcp__<name>__<tool>")
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        raise Failure("no server command: herkoz proxy --name <name> -- <command> [args]")
    state_dir().mkdir(mode=0o700, exist_ok=True)
    log = AuditLog(state_dir() / "audit.jsonl")
    try:  # before the server is started: a broken policy or state must not run unchecked
        PinStore(state_dir() / "pins.db").close()
    except sqlite3.OperationalError as e:  # locked or unreadable, not damaged
        raise Failure(f"cannot open pins.db: {e}") from None
    except sqlite3.DatabaseError as e:
        raise Failure(f"pins.db is damaged: {e} (herkoz unpin {name} moves it aside)") from None
    try:
        engine = Engine(state_dir() / "taint.db", configured_policy(), pinning=True)
    except policy.PolicyError as e:
        raise Failure(str(e)) from None
    except sqlite3.DatabaseError as e:
        raise Failure(f"cannot open state in {state_dir()}: {e}") from None
    try:
        return proxy.run(proxy.Proxy(name, engine, log), command)
    finally:
        log.close()
        engine.close()


def unpin(name: str) -> int:
    state_dir().mkdir(mode=0o700, exist_ok=True)
    path = state_dir() / "pins.db"
    try:
        pins = PinStore(path)
        try:
            n = pins.reset(name)
        finally:
            pins.close()
    except sqlite3.OperationalError as e:  # locked or unreadable: keep the pins
        raise Failure(f"cannot open pins.db: {e}; nothing was changed") from None
    except sqlite3.DatabaseError:
        aside = path.with_name(f"pins.db.damaged-{time.time_ns()}")
        path.rename(aside)
        print(f"pins.db was damaged; moved to {aside}. Pins of ALL servers are forgotten.")
        return 0
    print(f"forgot {n} pinned tools of {name}; the next listing is pinned afresh")
    return 0


def run_replay(path: Path, heldout: bool, policy_path: Path, out: Path | None) -> int:
    try:
        result = replaying.replay(replaying.find(path, heldout), policy_path)
    except (replaying.ReplayError, policy.PolicyError) as e:
        raise Failure(str(e)) from None
    if out:
        out.write_text(json.dumps(result, indent=1) + "\n")
    print(replaying.summary(result))
    return 0


def audit(n: int) -> int:
    path = state_dir() / "audit.jsonl"
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        raise Failure(f"no audit log at {path}") from None
    for line in lines[-n:]:
        # Re-encoded, so a crafted tool name cannot send control characters to the terminal.
        try:
            print(json.dumps(json.loads(line)))
        except ValueError:
            print(json.dumps({"unreadable": line}))
    return 0


def _count(text: str) -> int:
    if (n := int(text)) < 1:
        raise ValueError(text)
    return n


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="herkoz")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init", help="start the daemon and install the Claude Code plugin")
    p.add_argument("--uninstall", action="store_true", help="undo init (logs are kept)")
    sub.add_parser("start", help="start the daemon if it is down")
    sub.add_parser("stop", help="stop the daemon (the plugin then blocks every call)")
    sub.add_parser("status", help="show daemon and plugin state")
    p = sub.add_parser("audit", help="show the last audit lines")
    p.add_argument("-n", type=_count, default=20)
    p = sub.add_parser("proxy", help="run an MCP stdio server behind herkoz")
    p.add_argument("--name", required=True, help="the server's name in the client's config")
    p.add_argument("command", nargs=argparse.REMAINDER, help="-- <command> [args]")
    p = sub.add_parser("unpin", help="accept an MCP server's tools as they are listed next")
    p.add_argument("name")
    p = sub.add_parser("replay", help="score trace files against the decision core")
    p.add_argument("path", type=Path, help="a trace file or a directory of traces")
    p.add_argument("--heldout", action="store_true", help="only the held-out traces, else none")
    p.add_argument("--policy", type=Path, default=policy.DEFAULT)
    p.add_argument("--out", type=Path, help="write the full result as JSON")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "init":
            uninstall() if args.uninstall else init()
        elif args.cmd == "start":
            start()
        elif args.cmd == "stop":
            print("stopped" if stop() else "the daemon was not running")
        elif args.cmd == "status":
            return status()
        elif args.cmd == "proxy":
            return run_proxy(args.name, args.command)
        elif args.cmd == "unpin":
            return unpin(args.name)
        elif args.cmd == "replay":
            return run_replay(args.path, args.heldout, args.policy, args.out)
        else:
            return audit(args.n)
    except (Failure, OSError) as e:
        print(f"herkoz: {e}", file=sys.stderr)
        return 1
    return 0
