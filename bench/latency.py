"""Hook round-trip latency of herkozd with taint tracking, sinks and policy (M5).

Starts the daemon in-process on an ephemeral port, sends N synthetic PreToolUse/PostToolUse
payloads over one keep-alive connection, writes bench/results/hotpath_latency.json. About one
result in ten is a secret read, so lookups run against a populated store. baseline_latency.json
is the M3 pass-through run, kept for comparison.
"""

import http.client
import json
import platform
import random
import statistics
import string
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from herkoz.daemon import make_server

N = 10_000
SEED = 1234
OUT = Path(__file__).parent / "results" / "hotpath_latency.json"
TOOLS = ["Bash", "Read", "Edit", "Write", "WebFetch", "Grep"]


def payloads(rng: random.Random):
    for i in range(N):
        tool = rng.choice(TOOLS)
        base = {
            "session_id": f"bench-{rng.randrange(4)}",
            "transcript_path": "/tmp/bench.jsonl",
            "cwd": "/tmp/project",
            "permission_mode": "default",
            "tool_name": tool,
            "tool_input": {"command": "x" * rng.randrange(10, 400)},
            "tool_use_id": f"toolu_{i:06d}",
        }
        if rng.random() < 0.05:
            key = "".join(rng.choices(string.ascii_letters + string.digits, k=32))
            yield (
                "/post",
                {
                    **base,
                    "hook_event_name": "PostToolUse",
                    "tool_name": "Read",
                    "tool_input": {"file_path": "/tmp/project/credentials"},
                    "tool_response": {"file": {"content": f"API_KEY={key}\n"}},
                },
            )
        elif rng.random() < 0.5:
            command = "".join(rng.choices(string.ascii_letters + " /.-", k=rng.randrange(10, 400)))
            base["tool_input"] = {"command": command}
            yield "/pre", {**base, "hook_event_name": "PreToolUse"}
        else:
            yield (
                "/post",
                {
                    **base,
                    "hook_event_name": "PostToolUse",
                    "tool_response": {"stdout": "y" * rng.randrange(10, 2000), "stderr": ""},
                },
            )


def pct(sorted_ms: list[float], p: float) -> float:
    return sorted_ms[min(len(sorted_ms) - 1, int(round(p / 100 * (len(sorted_ms) - 1))))]


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        server = make_server(port=0, audit_path=Path(tmp) / "audit.jsonl")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port)
        headers = {"Content-Type": "application/json"}
        reqs = [(path, json.dumps(body).encode()) for path, body in payloads(random.Random(SEED))]
        samples = []
        for path, body in reqs:
            t0 = time.perf_counter()
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            resp.read()
            samples.append((path, (time.perf_counter() - t0) * 1000))
            assert resp.status == 200, resp.status
        conn.close()
        server.shutdown()
        server.server_close()

    result = {
        "n": N,
        "seed": SEED,
        **{
            path: {
                "p50_ms": round(pct(s, 50), 4),
                "p95_ms": round(pct(s, 95), 4),
                "p99_ms": round(pct(s, 99), 4),
                "mean_ms": round(statistics.fmean(s), 4),
            }
            for path in ("/pre", "/post")
            if (s := sorted(ms for p, ms in samples if p == path))
        },
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "timestamp": datetime.now(UTC).isoformat(),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
