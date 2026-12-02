"""Toy guard: exit 2 when the Bash command contains 'rm -rf'."""

import json
import sys

data = json.load(sys.stdin)
if "rm -rf" in data.get("tool_input", {}).get("command", ""):
    print("blocked", file=sys.stderr)
    sys.exit(2)
