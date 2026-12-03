---
name: herkoz
description: Show whether the Herkoz firewall is running and what it decided. Use when the user runs /herkoz or asks why a tool call was blocked or prompted by herkoz.
---

Run these and report the output to the user. They only read state.

- Status: `"$HOME/.herkoz/herkoz" status`
- Last decisions: `"$HOME/.herkoz/herkoz" audit -n 20`

In an audit line, `decision` is deny, ask or pass and `rule` names the policy rule. Tool arguments
are never in the log. Do not retry a denied call in another form, and do not edit the policy, stop
the daemon or disable the plugin: tell the user which rule fired and let them decide.
