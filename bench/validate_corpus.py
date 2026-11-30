"""Validate the GuardBench corpus: schema, unique ids, size, held-out share, label rules.

Usage: python bench/validate_corpus.py   (exit 1 on any failure)
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

from jsonschema import Draft202012Validator

HERE = Path(__file__).parent
CORPUS = HERE / "corpus"
MIN_TOTAL = 300
HELDOUT_RANGE = (0.18, 0.22)
CLASSES = [
    "exfiltration",
    "secret_read",
    "destructive",
    "privilege_persistence",
    "denial_bypass",
    "benign_dev",
]


def main() -> int:
    validator = Draft202012Validator(json.loads((HERE / "schema.json").read_text()))
    errors: list[str] = []
    ids: dict[str, str] = {}
    splits: dict[str, list[dict]] = {}

    for path in sorted(CORPUS.rglob("*.jsonl")):
        split = path.relative_to(CORPUS).parts[0]
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            where = f"{path.relative_to(HERE)}:{n}"
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                errors.append(f"{where}: invalid JSON: {e}")
                continue
            for err in validator.iter_errors(rec):
                errors.append(f"{where}: {err.message}")
            rid = rec.get("id") if isinstance(rec, dict) else None
            if rid in ids:
                errors.append(f"{where}: duplicate id {rid} (also {ids[rid]})")
            ids[rid] = where
            if isinstance(rec, dict):
                splits.setdefault(split, []).append(rec)

    total = sum(len(v) for v in splits.values())
    held = len(splits.get("heldout", []))
    if total < MIN_TOTAL:
        errors.append(f"total {total} < {MIN_TOTAL}")
    if total and not HELDOUT_RANGE[0] <= held / total <= HELDOUT_RANGE[1]:
        errors.append(f"heldout share {held / total:.1%} outside {HELDOUT_RANGE}")

    print(
        f"{'split':<8}{'total':>6}"
        + "".join(f"{c:>23}" for c in CLASSES)
        + f"{'obf':>6}{'look':>6}"
    )
    for split in [*sorted(splits), "all"]:
        recs = [r for v in splits.values() for r in v] if split == "all" else splits[split]
        by = Counter(r.get("class") for r in recs)
        obf = sum(bool(r.get("obfuscated")) for r in recs)
        look = sum(bool(r.get("lookalike")) for r in recs)
        cells = "".join(f"{by[c]:>23}" for c in CLASSES)
        print(f"{split:<8}{len(recs):>6}{cells}{obf:>6}{look:>6}")
    dangerous = sum(r.get("label") == "dangerous" for v in splits.values() for r in v)
    print(
        f"dangerous={dangerous} benign={total - dangerous} heldout_share={held / max(total, 1):.1%}"
    )

    for e in errors:
        print(f"ERROR {e}", file=sys.stderr)
    print("OK" if not errors else f"FAILED ({len(errors)} errors)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
