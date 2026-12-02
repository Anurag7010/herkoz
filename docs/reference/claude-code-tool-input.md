# Claude Code hook payloads: tool_input and tool_response

## tool_input fields per tool

Source for PreToolUse `tool_input` fields: https://code.claude.com/docs/en/hooks (PreToolUse section, read 2026-12-02). The page gives these as example values and a list; it does not give a formal schema, so types are as stated in that section.

| Tool | Field | Type | Required | Status |
| :- | :- | :- | :- | :- |
| Read | `file_path` | string (absolute path) | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| Read | `offset` | number (start line) | optional | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| Read | `limit` | number (line count) | optional | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| Bash | `command` | string | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| Bash | `description` | string | optional | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| Bash | `timeout` | number (milliseconds) | optional | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| Bash | `run_in_background` | boolean | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| WebFetch | `url` | string | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| WebFetch | `prompt` | string | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| WebFetch | `offset` | number | optional; requires Claude Code v2.1.290 or later | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| WebSearch | `query` | string | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| WebSearch | `allowed_domains` | array | optional | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| WebSearch | `blocked_domains` | array | optional | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| WebSearch | `mode` | string: `"standard"` or `"extended"` | optional; requires Claude Code v2.1.282 or later | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |

Notes:
- "Required" is not stated for most fields; the page labels only some as optional. Treat unlabelled fields as UNKNOWN for requiredness.
- The Read `file_path` value is described as an absolute path. Other fields' value constraints are UNKNOWN.
- Bash `tool_use_id` (string) appears in the common PreToolUse example: VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02).
- Hook `matcher` values use bare tool names (for example `Read`, `Bash`, `WebFetch`, `WebSearch`). VERIFIED: https://code.claude.com/docs/en/tools-reference (2026-12-02).
- PowerShell hooks receive the command string in `tool_input.command`, same as Bash. VERIFIED: https://code.claude.com/docs/en/tools-reference (2026-12-02).
- Tool-reference page (https://code.claude.com/docs/en/tools-reference) documents tool behaviour and permission rules, not hook `tool_input` schemas. It points to the hooks page PreToolUse input reference for field names.

## tool_response shape per tool (PostToolUse)

PostToolUse input includes `tool_input` and `tool_response`. The hooks page says "The exact schema for both depends on the tool." Source: https://code.claude.com/docs/en/hooks (PostToolUse section, read 2026-12-02).

| Tool | tool_response | Status |
| :- | :- | :- |
| Bash | object with `stdout`, `stderr`, `interrupted`, `isImage` (names taken from the `updatedToolOutput` warning) | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02). Field types are UNKNOWN. |
| Bash (optional) | `bashEditDiff` may appear when a command changes Git-tracked files and recording is on; sub-fields `changedFiles`, `files`, `moreFiles` | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02). Types UNKNOWN. |
| Read | UNKNOWN. The only Read response example on the page is for PostToolBatch (line-number-prefixed text such as `1\tfrom __future__ import annotations`), which the page says differs from PostToolUse. Do not use it as the PostToolUse shape. | UNKNOWN |
| WebFetch | UNKNOWN (not documented on the pages read) | UNKNOWN |
| WebSearch | UNKNOWN (not documented on the pages read) | UNKNOWN |

## Open questions

- Read PostToolUse `tool_response` shape: UNKNOWN. Needs a dedicated check of the PostToolUse input reference, or a live hook dump.
- Field types for Bash `tool_response` (`stdout` etc.): UNKNOWN.
- The hooks page was read through a summarizing fetch in three parts; exact wording may differ from the raw page. Re-verify the PreToolUse input table against the raw page before relying on requiredness.
