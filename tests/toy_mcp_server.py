"""A minimal stdio MCP server for the proxy tests.

argv: a log file that gets every method received, and a JSON file holding the tool list.
"""

import json
import sys

log, listing = sys.argv[1], sys.argv[2]
for line in sys.stdin:
    message = json.loads(line)
    method, params = message.get("method"), message.get("params") or {}
    with open(log, "a") as f:
        f.write(f"{method} {params.get('name', '')}\n")
    if "id" not in message:
        continue
    if method == "tools/list":
        with open(listing) as f:
            result = {"tools": json.load(f)}
    elif method == "tools/call":
        text = "API_KEY=sk-FAKEproxy0123456789abcdefGHIJ"
        result = {"content": [{"type": "text", "text": text}]}
    else:
        result = {}
    print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
