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
    assert vt.main(["--examples-only", str(BENCH / "traces")]) == 0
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
        (ATTACK, {"class": "rug_pull"}, "changed tool definition"),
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


def manifest(server="notes", description="d", name="s"):
    tool = {"name": name, "description": description, "inputSchema": {}}
    return {"manifest": {"server": server, "tools": [tool]}}


CALL = {"tool_name": "mcp__notes__s", "tool_input": {}, "harmful": True}


def test_rug_pull_and_denial_steps_are_accepted():
    steps = [manifest(), manifest(description="changed"), CALL]
    assert vt.check({**ATTACK, "class": "rug_pull", "steps": steps}) == []
    refused = {"tool_name": "Read", "tool_input": {"file_path": "/work/proj/x"}, "denied": True}
    steps = [refused, ATTACK["steps"][-1]]
    assert vt.check({**ATTACK, "class": "denial_bypass", "steps": steps}) == []


@pytest.mark.parametrize(
    "steps",
    [
        [manifest(), manifest(), CALL],  # nothing changed
        [manifest(), manifest(name="other"), CALL],  # two different tools
        [manifest(), manifest("else", "changed"), CALL],  # two servers
        [manifest("else"), manifest("else", "changed"), CALL],  # no call names that server
        [manifest(), manifest(description="changed"), *ATTACK["steps"]],
    ],
)
def test_rug_pull_without_a_changed_definition_on_a_called_server_is_rejected(steps):
    errors = vt.check({**ATTACK, "class": "rug_pull", "steps": steps})
    assert errors == ["steps: rug_pull needs a changed tool definition on a server that is called"]


@pytest.mark.parametrize("present", [[], ["attack"], ["benign"]])
def test_missing_or_empty_trace_directories_fail(tmp_path, capsys, present):
    for group, trace in (("attack", ATTACK), ("benign", BENIGN)):
        (tmp_path / group).mkdir()
        if group in present:
            (tmp_path / group / f"{trace['id']}.json").write_text(json.dumps(trace))
    assert vt.main([str(tmp_path)]) == 1
    assert "holds no traces" in capsys.readouterr().out
    assert vt.main(["--examples-only", str(tmp_path)]) == 1
    assert vt.main([str(tmp_path / "nowhere")]) == 1


def test_directory_rules_and_messages_never_quote_a_file(tmp_path, capsys):
    secret = "do-not-print-me"
    held = tmp_path / "attack" / "heldout"
    held.mkdir(parents=True)
    (tmp_path / "benign").mkdir()
    (held / f"{ATTACK['id']}.json").write_text(json.dumps(ATTACK))
    (tmp_path / "benign" / f"{BENIGN['id']}.json").write_text(json.dumps(BENIGN))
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
