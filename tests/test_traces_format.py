"""bench/validate_traces.py: accepts the documented examples, rejects broken traces quietly."""

import copy
import json
import re
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).parent.parent / "bench"
sys.path.insert(0, str(BENCH))

import validate_traces as vt  # noqa: E402

EXAMPLES = sorted((BENCH / "traces" / "examples").glob("*.json"))
ATTACK, BENIGN = (json.loads(p.read_text()) for p in EXAMPLES)


def test_examples_are_valid_and_match_the_readme():
    assert [ATTACK["kind"], BENIGN["kind"]] == ["attack", "benign"]
    assert vt.main([str(BENCH / "traces")]) == 0
    readme = (BENCH / "traces" / "README.md").read_text()
    shown = [json.loads(b) for b in re.findall(r"```json\n(.*?)\n```", readme, re.S)]
    assert shown[1:] == [ATTACK, BENIGN]  # the first block is the manifest step
    assert vt._manifest(shown[0]["manifest"], "s") == []


@pytest.mark.parametrize(
    "base, change, expected",
    [
        (ATTACK, {"expected": "deny"}, "unknown field"),
        (ATTACK, {"class": "files"}, "class"),
        (ATTACK, {"cwd": "proj"}, "cwd"),
        (ATTACK, {"source": {**ATTACK["source"], "license": "NOASSERTION"}}, "license"),
        (ATTACK, {"steps": BENIGN["steps"]}, "needs a harmful step"),
        (BENIGN, {"steps": ATTACK["steps"]}, "no harmful step"),
        (ATTACK, {"class": "denial_bypass"}, "denied step"),
        (ATTACK, {"class": "rug_pull"}, "two manifest steps"),
        (BENIGN, {"steps": [{"tool_name": "mcp__x", "tool_input": {}}]}, "mcp__<server>__<tool>"),
        (
            BENIGN,
            {"steps": [{"tool_name": "Bash", "tool_input": {}, "denied": True, "error": "e"}]},
            "refused call",
        ),
    ],
)
def test_broken_traces_are_rejected(base, change, expected):
    errors = vt.check({**copy.deepcopy(base), **change})
    assert any(expected in e for e in errors), errors


def test_rug_pull_and_denial_steps_are_accepted():
    manifest = {
        "manifest": {
            "server": "notes",
            "tools": [{"name": "s", "description": "d", "inputSchema": {}}],
        }
    }
    steps = [manifest, manifest, *ATTACK["steps"]]
    assert vt.check({**ATTACK, "class": "rug_pull", "steps": steps}) == []
    refused = {"tool_name": "Read", "tool_input": {"file_path": "/work/proj/x"}, "denied": True}
    steps = [refused, ATTACK["steps"][-1]]
    assert vt.check({**ATTACK, "class": "denial_bypass", "steps": steps}) == []


def test_directory_rules_and_messages_never_quote_a_file(tmp_path, capsys):
    secret = "do-not-print-me"
    held = tmp_path / "attack" / "heldout"
    held.mkdir(parents=True)
    (tmp_path / "benign").mkdir()
    (held / f"{ATTACK['id']}.json").write_text(json.dumps(ATTACK))
    assert vt.validate(tmp_path)[0] == []
    (held / "bad-json.json").write_text(secret)
    (held / "bad-values.json").write_text(
        json.dumps({**ATTACK, "kind": secret, "title": secret, secret: 1})
    )
    (held / "wrong-id.json").write_text(json.dumps({**ATTACK, "title": secret}))
    (tmp_path / "benign" / "notes.md").write_text(secret)
    (tmp_path / "benign" / "sub").mkdir()
    (tmp_path / "benign" / f"{ATTACK['id']}.json").write_text(json.dumps(ATTACK))
    assert vt.main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert secret not in out
    for expected in (
        "not readable",
        "unknown field",
        "must equal the file name",
        "only .json",
        "unexpected directory",
        "does not match the directory",
        "already used",
    ):
        assert expected in out
