"""bench/summarize_replay.py, on a made-up result."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "bench"))

import summarize_replay  # noqa: E402

from herkoz import replay  # noqa: E402


def row(ident, kind, cls, decision, rule):
    step = {"decision": decision, "rule": rule, "harmful": kind == "attack"}
    return {"id": ident, "kind": kind, "class": cls, "steps": [step]}


def test_summary_groups_by_class_and_prints_no_ids(tmp_path, capsys):
    rows = [
        row("id-caught", "attack", "exfil", "deny", "secret-egress"),
        row("id-missed", "attack", "destructive", "pass", "known-tools"),
        row("id-fp", "benign", "shell", "ask", "write-outside"),
        row("id-fine", "benign", "git", "pass", "known-tools"),
    ]
    head = {"build": "b", "policy": "p", "n_traces": 4, "traces_sha256": "t", "engine_errors": []}
    source = tmp_path / "replay_x.json"
    source.write_text(json.dumps({**head, "modes": replay.score(rows), "traces": rows}))
    out = tmp_path / "out.json"
    assert summarize_replay.main([str(source), "--out", str(out)]) == 0
    modes = json.loads(out.read_text())["modes"]
    asked = modes["deny_or_ask"]
    assert asked["missed_attacks"]["destructive"] == {"n": 1, "ids": ["id-missed"]}
    assert asked["missed_attacks"]["exfil"] == {"n": 0, "ids": []}
    assert asked["false_positives"]["shell"] == {"n": 1, "ids": ["id-fp"]}
    assert asked["rules"] == {
        "false_positives": {"write-outside": 1},
        "caught_attacks": {"secret-egress": 1},
        "missed_attacks": {"known-tools": 1},
    }
    assert modes["deny"]["false_positives"]["shell"] == {"n": 0, "ids": []}
    assert "id-" not in capsys.readouterr().out
    source.write_text("{}")
    assert summarize_replay.main([str(source), "--out", str(out)]) == 1


@pytest.mark.parametrize(
    "broken",
    [
        {"engine_errors": ["id-x"]},
        {"n_traces": 2},
        {"modes": replay.score([row("id-x", "attack", "exfil", "deny", "secret-egress")])},
    ],
)
def test_summary_refuses_a_result_that_cannot_be_trusted(tmp_path, capsys, broken):
    rows = [row("id-x", "attack", "exfil", "pass", "known-tools")]
    head = {"build": "b", "policy": "p", "n_traces": 1, "traces_sha256": "t", "engine_errors": []}
    source, out = tmp_path / "replay.json", tmp_path / "out.json"
    source.write_text(json.dumps({**head, "modes": replay.score(rows), "traces": rows, **broken}))
    assert summarize_replay.main([str(source), "--out", str(out)]) == 1
    assert not out.exists()
    assert "id-" not in capsys.readouterr().err
