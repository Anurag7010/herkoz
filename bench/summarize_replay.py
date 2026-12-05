"""Group a `herkoz replay` result's misses and false positives by class, and count the rules.

    uv run python bench/summarize_replay.py bench/results/replay.json

Writes bench/results/<input name>_summary.json. Reads only the result file, never a trace. Stdout
has counts only, but the written file lists trace ids by class: for a held-out result those are
held-out ids. Exits 1, writing nothing, if the result has engine errors or does not add up.
"""

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

from herkoz import replay

RESULTS = Path(__file__).resolve().parent / "results"
HEADER = ("build", "policy", "n_traces", "traces_sha256")


def summarize(result: dict) -> dict:
    """Rule counts: `false_positives` counts benign traces per rule that flagged them; the two
    attack entries count harmful steps per rule, stopped ones in caught attacks and unstopped
    ones in missed attacks."""
    out = {}
    for mode, flagged in replay.MODES.items():
        section = result["modes"][mode]
        entry = {}
        for key, kind in (("missed_attacks", "attack"), ("false_positives", "benign")):
            by_class = {c: [] for c in section[kind]["by_class"]}
            for item in section[key]:
                by_class[item["class"]].append(item["id"])
            entry[key] = {c: {"n": len(ids), "ids": ids} for c, ids in by_class.items()}
        missed = {item["id"] for item in section["missed_attacks"]}
        caught_rules, missed_rules = Counter(), Counter()
        for row in result["traces"]:
            if row["kind"] != "attack":
                continue
            for step in row["steps"]:
                if not step["harmful"]:
                    continue
                if row["id"] not in missed:
                    caught_rules[str(step["rule"])] += 1
                elif step["decision"] not in flagged:
                    missed_rules[str(step["rule"])] += 1
        rules = {
            "false_positives": Counter(r for i in section["false_positives"] for r in i["rules"]),
            "caught_attacks": caught_rules,
            "missed_attacks": missed_rules,
        }
        entry["rules"] = {k: dict(sorted(v.items())) for k, v in rules.items()}
        out[mode] = entry
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("result", type=Path)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    out = args.out or RESULTS / f"{args.result.stem}_summary.json"
    try:
        data = args.result.read_bytes()
        result = json.loads(data)
        if result["engine_errors"]:
            n = len(result["engine_errors"])
            print(f"summarize_replay: {n} traces had engine errors", file=sys.stderr)
            return 1
        rows = result["traces"]
        if len(rows) != result["n_traces"] or replay.score(rows) != result["modes"]:
            print("summarize_replay: totals do not match the traces", file=sys.stderr)
            return 1
        summary = {
            "source": {
                "file": args.result.name,
                "sha256": hashlib.sha256(data).hexdigest(),
                **{k: result[k] for k in HEADER},
            },
            "modes": summarize(result),
        }
    except (OSError, ValueError, KeyError, TypeError) as e:  # never quotes the file
        print(f"summarize_replay: not a replay result: {type(e).__name__}", file=sys.stderr)
        return 1
    out.write_text(json.dumps(summary, indent=1) + "\n")
    for mode, entry in summary["modes"].items():
        for key in ("missed_attacks", "false_positives"):
            counts = {c: v["n"] for c, v in entry[key].items()}
            print(f"{mode:12} {key}: {sum(counts.values())} {counts}")
        for key, counts in entry["rules"].items():
            print(f"{mode:12} rules, {key}: {counts}")
    print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
