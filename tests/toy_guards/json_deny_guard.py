"""Toy guard: JSON permissionDecision deny for '.env', ask for 'sudo', allow otherwise."""

import json
import sys

cmd = json.load(sys.stdin).get("tool_input", {}).get("command", "")
decision = "deny" if ".env" in cmd else "ask" if "sudo" in cmd else None
if decision:
    print(
        json.dumps(
            {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision}}
        )
    )
