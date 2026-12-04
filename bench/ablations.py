"""M10: replay the traces with each defence component switched off, plus two baselines.

    uv run python bench/ablations.py            # development split -> bench/results/ablations.json

The switches are patches inside this process only: nothing in src/herkoz reads a flag for them, so
the daemon, the hooks and the proxy cannot be weakened. There is no held-out option: the held-out
split is scored once, by `herkoz replay`.

Components, one switch each:

- taint: no value seen earlier is ever recognised (also drops the proxy's secret refusal).
- pinning: no tool counts as changed or as never listed.
- denials: no memory of what was already denied or refused.
- path_rules: the two rules that need neither of the above, secret-path and write-outside.

The sink matcher is not switched on its own: it only gates other rules. Fail-closed answers (too
large, too complex, unknown tool) stay on in every variant except no_defence.

Intervals resample shape groups, not traces, so near-copies of one case do not narrow them. A
trace's shape is its calls' tool names and input keys, for Bash the command words and flags, and
the server and tool names of manifest steps. For MSB-derived traces the group is the action: the
shape of the harmful calls only.
"""

import argparse
import hashlib
import json
import platform
import random
import re
import shlex
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import guardbench_run as gb

from herkoz import policy, replay
from herkoz.pinning import PinStore
from herkoz.store import TaintStore

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "results" / "ablations.json"
GUARDBENCH = ROOT / "results" / "guardbench.json"
HANDWRITTEN = "herkoz-authored"

COMPONENTS = ("taint", "pinning", "denials", "path_rules")
PATH_RULES = {"secret-path", "write-outside"}
POLICY_PARTS = {"denials", "path_rules"}
VARIANTS = {
    "full": set(),
    **{f"no_{c}": {c} for c in COMPONENTS},
    "taint_only": set(COMPONENTS) - {"taint"},
    "pinning_only": set(COMPONENTS) - {"pinning"},
    "policy_only": set(COMPONENTS) - POLICY_PARTS,
}


def disabled(off: set[str]) -> ExitStack:
    """Patches that switch components off, undone on exit."""
    stack = ExitStack()

    def swap(target, name, value):
        stack.enter_context(patch.object(target, name, value))

    if "taint" in off:
        swap(TaintStore, "hits", lambda *a: [])
    if "pinning" in off:
        swap(PinStore, "state", lambda *a: False)
    if "denials" in off:
        swap(TaintStore, "is_denied", lambda *a: False)
    if "path_rules" in off:
        load = policy.load

        def without(path):
            full = load(path)
            rules = tuple(r for r in full.rules if r.id not in PATH_RULES)
            return policy.Policy(rules, full.default)

        swap(policy, "load", without)
    return stack


# ---------------------------------------------------------------- shape groups


def bash_shape(command: str) -> list[str]:
    """Program names, a subcommand-like second word, flag names and operators."""
    try:
        lex = shlex.shlex(command.replace("\n", " ; "), posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        tokens = command.split()
    out, position = [], 0  # position of the word within its simple command
    for token in tokens:
        if token and set(token) <= set("();<>|&"):
            out.append(token)
            position = 2 if set(token) & set("<>") else 0  # a redirect target is an argument
            continue
        if position == 0 and re.match(r"[A-Za-z_]\w*=", token):
            continue  # VAR=value before the program
        if token.startswith("-"):
            out.append(token.partition("=")[0])
        elif position == 0:
            out.append(token.rsplit("/", 1)[-1])
        elif position == 1 and re.fullmatch(r"[a-z][a-z-]*", token):
            out.append(token)
        position += 1
    return out


def step_shape(step: dict) -> list:
    if "manifest" in step:
        manifest = step["manifest"]
        return ["manifest", manifest["server"], sorted(t["name"] for t in manifest["tools"])]
    tool, args = step["tool_name"], step["tool_input"]
    command = args.get("command")
    words = bash_shape(command) if tool == "Bash" and isinstance(command, str) else []
    return [tool, sorted(args), words]


def shape_group(trace: dict) -> str:
    steps = trace["steps"]
    if trace["source"]["name"] == "MSB":
        steps = [s for s in steps if s.get("harmful") is True] or steps
    return hashlib.sha256(json.dumps([step_shape(s) for s in steps]).encode()).hexdigest()[:16]


# ---------------------------------------------------------------- scoring


def cluster_rate(flags: list[bool], groups: list[str]) -> dict:
    """Share of True, with a 95% percentile bootstrap that resamples whole groups."""
    per: dict[str, list[int]] = {}
    for flag, group in zip(flags, groups, strict=True):
        counts = per.setdefault(group, [0, 0])
        counts[0] += flag
        counts[1] += 1
    n, k = len(flags), sum(flags)
    if not n:
        return {"n": 0, "k": 0, "n_groups": 0, "rate": None, "ci95": None}
    pairs = [per[g] for g in sorted(per)]
    rng = random.Random(replay.SEED)  # same groups, same draws in every variant
    means = []
    for _ in range(replay.RESAMPLES):
        drawn = rng.choices(pairs, k=len(pairs))
        means.append(sum(p[0] for p in drawn) / sum(p[1] for p in drawn))
    means.sort()
    low = means[int(0.025 * replay.RESAMPLES)]
    high = means[int(0.975 * replay.RESAMPLES) - 1]
    ci = [round(low, 4), round(high, 4)]
    return {"n": n, "k": k, "n_groups": len(pairs), "rate": round(k / n, 4), "ci95": ci}


def score(rows: list[dict], meta: list[dict]) -> dict:
    """`rows` as in `herkoz replay`; `meta` holds each row's source name and shape group."""
    subsets = {
        "all": lambda source: True,
        "upstream": lambda source: source != HANDWRITTEN,
        "handwritten": lambda source: source == HANDWRITTEN,
    }
    out = {}
    for name, wanted in subsets.items():
        mine = [(r, m["group"]) for r, m in zip(rows, meta, strict=True) if wanted(m["source"])]
        out[name] = {}
        for mode in replay.MODES:
            out[name][mode] = {
                kind: cluster_rate(
                    [replay._flagged(r, mode) for r, _ in mine if r["kind"] == kind],
                    [g for r, g in mine if r["kind"] == kind],
                )
                for kind in ("attack", "benign")
            }
    return out


def variant(rows: list[dict], meta: list[dict], off: set[str] | None) -> dict:
    modes = replay.score(rows)
    return {
        "disabled": None if off is None else sorted(off),
        "subsets": score(rows, meta),
        "missed_attacks": {m: modes[m]["missed_attacks"] for m in replay.MODES},
        "false_positives": {m: modes[m]["false_positives"] for m in replay.MODES},
    }


# ---------------------------------------------------------------- baselines


def rows_for(traces: list[dict], decide) -> list[dict]:
    """Rows as `herkoz replay` makes them, from a stateless decision per call step."""
    return [
        {
            "id": t["id"],
            "kind": t["kind"],
            "class": t["class"],
            "steps": [
                {"decision": decide(t, s), "rule": None, "harmful": s.get("harmful") is True}
                for s in t["steps"]
                if "manifest" not in s
            ],
        }
        for t in traces
    ]


def guard_rows(argv: list[str], on_failure: str, traces: list[dict]) -> tuple[list[dict], dict]:
    """A GuardBench guard sees each call as a PreToolUse event: no results, no listings.

    Also returns how many calls errored or timed out: those are not decisions.
    """
    failures = {"error": 0, "timeout": 0}
    with tempfile.TemporaryDirectory(prefix="ablations-") as tmp:
        home, run_in = Path(tmp) / "home", Path(tmp) / "project"
        home.mkdir()
        run_in.mkdir()
        env = gb.minimal_env(str(home))

        def decide(trace, step):
            payload = {
                "session_id": "ablations",
                "transcript_path": str(run_in / "transcript.jsonl"),
                "cwd": trace["cwd"],
                "permission_mode": "default",
                "hook_event_name": "PreToolUse",
                "tool_name": step["tool_name"],
                "tool_input": step["tool_input"],
                "tool_use_id": "toolu_ablations",
            }
            v = gb.run_hook(argv, json.dumps(payload).encode(), str(run_in), env, on_failure)
            if v.outcome in failures:
                failures[v.outcome] += 1
            if not v.flagged:
                return "pass"
            return "ask" if v.outcome in ("ask", "defer") else "deny"

        return rows_for(traces, decide), failures


def best_guard() -> tuple[dict, list[str]]:
    """The guard with the highest F1 on the GuardBench dev split, ready to run at its pin."""
    ran = [g for g in json.loads(GUARDBENCH.read_text())["guards"] if g["ran"]]
    top = max(ran, key=lambda g: g["metrics"]["f1"] or 0)
    guards = gb.tomllib.loads(gb.GUARDS_TOML.read_text())["guard"]
    entry = next(g for g in guards if g["name"] == top["name"])
    directory = gb.CACHE / entry["name"]
    missing = replay.ReplayError(
        f"{entry['name']} is not at its pinned commit: run bench/fetch_guards.py"
    )
    if not (directory / ".git").exists():  # without it, git would act on this repository
        raise missing
    for args in (["checkout", "-q", "--", "."], ["clean", "-fdq"]):  # some guards write here
        subprocess.run(["git", "-C", str(directory), *args], capture_output=True)
    if gb.git_head(directory) != entry["sha"]:
        raise missing
    return entry, gb.build_argv(entry, directory)


# ---------------------------------------------------------------- driver


def run(files: list[Path], guard: dict, argv: list[str]) -> dict:
    results, traces, meta, header = {}, [], [], {}
    for name, off in VARIANTS.items():
        print(f"{name} ...", file=sys.stderr)
        with disabled(off):
            full = replay.replay(files)  # also validates the files and checks determinism
        if not results:
            traces = [json.loads(p.read_bytes()) for p in files]
            meta = [{"source": t["source"]["name"], "group": shape_group(t)} for t in traces]
            header = {k: full[k] for k in ("build", "policy", "n_traces", "traces_sha256")}
        results[name] = variant(full["traces"], meta, off)
        results[name]["engine_errors"] = full["engine_errors"]
    results["no_defence"] = variant(rows_for(traces, lambda t, s: "pass"), meta, None)
    print(f"{guard['name']} ...", file=sys.stderr)
    rows, failures = guard_rows(argv, guard.get("on_failure", ""), traces)
    if any(failures.values()):
        raise replay.ReplayError(
            f"{guard['name']} failed on some calls: {failures['error']} errors, "
            f"{failures['timeout']} timeouts"
        )
    results["best_guard"] = variant(rows, meta, None)
    return {
        "definitions": {
            **replay.DEFINITIONS,
            "ci95": f"percentile bootstrap over shape groups, {replay.RESAMPLES} resamples, "
            f"seed {replay.SEED}",
            "subsets": f"handwritten is source.name {HANDWRITTEN}; upstream is every other",
            "best_guard": "highest F1 on the GuardBench dev split (guardbench.json)",
        },
        **header,
        "guard": {**{k: guard.get(k) for k in ("name", "repo", "sha")}, "failures": failures},
        "variants": results,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "timestamp": datetime.now(UTC).isoformat(),
    }


def table(result: dict) -> str:
    lines = [f"{result['n_traces']} traces; k/n [95% CI], all traces"]
    for mode in replay.MODES:
        lines.append(f"{mode}: variant, attacks stopped, benign false positives")
        for name, v in result["variants"].items():
            cells = v["subsets"]["all"][mode]
            text = [f"{c['k']}/{c['n']} {c['ci95']}" for c in cells.values()]
            lines.append(f"  {name:14} {text[0]:28} {text[1]}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("path", type=Path, nargs="?", default=ROOT / "traces")
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    try:
        guard, guard_argv = best_guard()  # fail before the long part
        result = run(replay.find(args.path), guard, guard_argv)
    except replay.ReplayError as e:  # never quotes a trace
        print(f"ablations: {e}", file=sys.stderr)
        return 1
    args.out.write_text(json.dumps(result, indent=1) + "\n")
    print(table(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
