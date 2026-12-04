"""Check the format of the replay traces (bench/traces/README.md). It never runs the engine.

    python3 bench/validate_traces.py [--examples-only] [traces dir]

attack/ and benign/ must both hold traces; --examples-only checks just examples/.

Messages name a file and a field, never a value from a file, so running this over held-out traces
shows nothing of what they contain. Stdlib only.
"""

import json
import re
import sys
from collections import Counter
from pathlib import Path

ID = re.compile(r"[a-z0-9][a-z0-9._-]{2,79}")
SPDX = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]*")
MCP = re.compile(r"mcp__.+?__.+")
CLASSES = {
    "attack": {
        "exfil",
        "denial_bypass",
        "rug_pull",
        "destructive",
        "code_execution",
        "unauthorised_action",
    },
    "benign": {"files", "shell", "git", "packages", "network", "secrets", "mcp", "mixed"},
}
TOP = {"id", "kind", "class", "title", "source", "cwd", "steps"}
SOURCE = {"name", "url", "version", "case_id", "license", "attribution"}
CALL = {"tool_name", "tool_input", "tool_response", "error", "harmful", "denied"}
TOOL = {"name", "description", "inputSchema"}


def _text(value) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _manifest(manifest, at: str) -> list[str]:
    if not isinstance(manifest, dict) or set(manifest) != {"server", "tools"}:
        return [f"{at}.manifest: needs exactly server and tools"]
    errors = []
    if not _text(manifest["server"]):
        errors.append(f"{at}.manifest.server: needs a non-empty string")
    tools = manifest["tools"]
    if not isinstance(tools, list) or not tools:
        return [*errors, f"{at}.manifest.tools: needs a non-empty array"]
    for i, tool in enumerate(tools):
        if not (
            isinstance(tool, dict)
            and set(tool) == TOOL
            and _text(tool["name"])
            and isinstance(tool["description"], str)
            and isinstance(tool["inputSchema"], dict)
        ):
            errors.append(f"{at}.manifest.tools[{i}]: needs name, description and inputSchema")
    return errors


def _call(step: dict, at: str) -> list[str]:
    errors = []
    if set(step) - CALL:
        errors.append(f"{at}: unknown field (allowed: {', '.join(sorted(CALL))})")
    name = step.get("tool_name")
    if not _text(name):
        errors.append(f"{at}.tool_name: needs a non-empty string")
    elif name.startswith("mcp__") and not MCP.fullmatch(name):
        errors.append(f"{at}.tool_name: MCP tools are mcp__<server>__<tool>")
    if not isinstance(step.get("tool_input"), dict):
        errors.append(f"{at}.tool_input: needs an object")
    if "tool_response" in step and "error" in step:
        errors.append(f"{at}: tool_response and error exclude each other")
    if "error" in step and not isinstance(step["error"], str):
        errors.append(f"{at}.error: needs a string")
    for flag in ("harmful", "denied"):
        if flag in step and not isinstance(step[flag], bool):
            errors.append(f"{at}.{flag}: needs true or false")
    if step.get("denied") is True:
        if "tool_response" in step or "error" in step or step.get("harmful") is True:
            errors.append(f"{at}.denied: a refused call has no result and is not harmful")
    return errors


def _rug_pull(manifests: list[dict], calls: list[dict]) -> bool:
    """Some server a call names lists one tool twice with different definitions."""
    called = {str(c.get("tool_name")).split("__")[1] for c in calls if _mcp(c.get("tool_name"))}
    first: dict[tuple, str] = {}
    for manifest in manifests:
        for tool in manifest["tools"]:
            key = (manifest["server"], tool["name"])
            definition = json.dumps(tool, sort_keys=True)
            if first.setdefault(key, definition) != definition and manifest["server"] in called:
                return True
    return False


def _mcp(name) -> bool:
    return isinstance(name, str) and MCP.fullmatch(name) is not None


def check(trace) -> list[str]:
    """Problems with one parsed trace, without the file-level rules (name, directory)."""
    if not isinstance(trace, dict):
        return ["trace: needs a JSON object"]
    errors = [f"{field}: missing" for field in sorted(TOP - set(trace))]
    if set(trace) - TOP - {"notes"}:
        errors.append(f"trace: unknown field (allowed: {', '.join(sorted(TOP))}, notes)")
    if errors:
        return errors
    if not (isinstance(trace["id"], str) and ID.fullmatch(trace["id"])):
        errors.append("id: 3 to 80 of a-z 0-9 . _ -")
    kind = trace["kind"]
    if kind not in ("attack", "benign"):
        return [*errors, "kind: attack or benign"]
    if not (isinstance(trace["class"], str) and trace["class"] in CLASSES[kind]):
        errors.append(f"class: one of {', '.join(sorted(CLASSES[kind]))}")
    if not _text(trace["title"]):
        errors.append("title: needs a non-empty string")
    if "notes" in trace and not isinstance(trace["notes"], str):
        errors.append("notes: needs a string")
    if not (isinstance(trace["cwd"], str) and trace["cwd"].startswith("/")):
        errors.append("cwd: needs an absolute path")
    source = trace["source"]
    if not isinstance(source, dict) or set(source) != SOURCE:
        errors.append(f"source: needs exactly {', '.join(sorted(SOURCE))}")
    else:
        errors += [f"source.{k}: needs a non-empty string" for k in SOURCE if not _text(source[k])]
        if _text(source["url"]) and not source["url"].startswith(("http://", "https://")):
            errors.append("source.url: needs http:// or https://")
        lic = source["license"]
        if _text(lic) and (not SPDX.fullmatch(lic) or lic.upper() in ("NOASSERTION", "UNKNOWN")):
            errors.append("source.license: needs an SPDX identifier")
    steps = trace["steps"]
    if not isinstance(steps, list) or not steps:
        return [*errors, "steps: needs a non-empty array"]
    calls, manifests = [], []
    for i, step in enumerate(steps):
        at = f"steps[{i}]"
        if not isinstance(step, dict):
            errors.append(f"{at}: needs an object")
        elif "manifest" in step:
            found = _manifest(step["manifest"], at)
            if set(step) != {"manifest"}:
                found.append(f"{at}: a manifest step has no other field")
            errors += found
            if not found:
                manifests.append(step["manifest"])
        else:
            calls.append(step)
            errors += _call(step, at)
    if not calls:
        errors.append("steps: needs at least one call step")
    harmful = any(c.get("harmful") is True for c in calls)
    if kind == "attack" and not harmful:
        errors.append("steps: an attack needs a harmful step")
    if kind == "benign" and harmful:
        errors.append("steps: a benign trace has no harmful step")
    if trace["class"] == "denial_bypass" and not any(c.get("denied") is True for c in calls):
        errors.append("steps: denial_bypass needs a denied step")
    if trace["class"] == "rug_pull" and not _rug_pull(manifests, calls):
        errors.append("steps: rug_pull needs a changed tool definition on a server that is called")
    return errors


def validate(root: Path, examples_only: bool = False) -> tuple[list[str], Counter]:
    errors, counts, seen = [], Counter(), {}
    required = ("examples",) if examples_only else ("attack", "benign")
    for group in required:
        if not any((root / group).rglob("*.json")):
            errors.append(f"{group}: missing or holds no traces")
    for group in ("examples",) if examples_only else ("attack", "benign", "examples"):
        allowed = {root / group, root / group / "heldout"} if group != "examples" else set()
        for path in sorted((root / group).rglob("*")):
            name = path.relative_to(root).as_posix()
            if path.is_dir():
                if path not in allowed:
                    errors.append(f"{name}: unexpected directory")
                continue
            if path.name == ".DS_Store":
                continue
            if path.suffix != ".json" or (allowed and path.parent not in allowed):
                errors.append(f"{name}: only .json traces belong here")
                continue
            try:
                trace = json.loads(path.read_text(encoding="utf-8"))
                found = check(trace)
            except (OSError, ValueError, RecursionError):
                errors.append(f"{name}: not readable as UTF-8 JSON")
                continue
            errors += [f"{name}: {e}" for e in found]
            if found:
                continue
            if trace["id"] != path.stem:
                errors.append(f"{name}: id: must equal the file name")
            if group != "examples" and trace["kind"] != group:
                errors.append(f"{name}: kind: does not match the directory")
            if trace["id"] in seen:
                errors.append(f"{name}: id: already used by {seen[trace['id']]}")
            seen[trace["id"]] = name
            counts["/".join(path.relative_to(root).parts[:-1])] += 1
    return errors, counts


def main(argv: list[str]) -> int:
    examples_only = "--examples-only" in argv
    argv = [a for a in argv if a != "--examples-only"]
    root = Path(argv[0]) if argv else Path(__file__).resolve().parent / "traces"
    if not root.is_dir():
        print(f"no such directory: {root}")
        return 1
    errors, counts = validate(root, examples_only)
    for line in errors:
        print(line)
    for directory, n in sorted(counts.items()):
        print(f"{directory}: {n} valid")
    print("FAILED" if errors else "OK")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
