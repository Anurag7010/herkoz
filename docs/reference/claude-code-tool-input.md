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

## PostToolUse input fields

Source: https://code.claude.com/docs/en/hooks (PostToolUse section, "PostToolUse input", read 2026-12-02). The page has no bulleted field list for this event. Its fields come from the JSON example and the common-field table. The example's top-level keys are: `session_id`, `transcript_path`, `cwd`, `permission_mode`, `hook_event_name`, `tool_name`, `tool_input`, `tool_response`, `tool_use_id`, `duration_ms`.

| Field | Type | Required | Status |
| :- | :- | :- | :- |
| `session_id` | string | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02); "Current session identifier" (common input fields) |
| `transcript_path` | string (path) | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02); "Path to conversation JSON" (common input fields) |
| `cwd` | string | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02); "Current working directory when the hook is invoked" |
| `permission_mode` | string: `"default"`, `"plan"`, `"acceptEdits"`, `"auto"`, `"dontAsk"`, `"bypassPermissions"` | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02); "Current permission mode" (common input fields) |
| `hook_event_name` | string; value `"PostToolUse"` in the example | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02); "Name of the event that fired" |
| `tool_name` | string; example `"Write"` | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) (JSON example) |
| `tool_input` | object: "the arguments sent to the tool" | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02); "The input includes both `tool_input`, the arguments sent to the tool, and `tool_response`, the result it returned." |
| `tool_response` | see "PostToolUse tool_response" below | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02); "the result it returned" |
| `tool_use_id` | string; example `"toolu_01ABC123..."` | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) (JSON example) |
| `duration_ms` | number (milliseconds) | optional | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02); "Optional. Tool execution time in milliseconds. Excludes time spent in permission prompts and PreToolUse hooks" |
| `mcp_server` | object with `name` and `source`; present for MCP tools only | not stated | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02); "For an MCP tool, the input also carries the `mcp_server` object." Requires Claude Code v2.1.274 or later (PreToolUse input note). `source` values include `plugin`, `sdk`, `user`, `project`. |

Notes:
- Version note: before v2.1.319, PostToolUse hooks did not start after the user interrupted the turn with a message, and a running hook was stopped. VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02).
- PostToolUse hooks from managed settings can also run after some failed calls. VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02).
- Requiredness of input fields is not stated on the page. The page only labels `duration_ms` as optional. Treat the rest as UNKNOWN for requiredness.

## PostToolUse tool_response

General rule, VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02): "The exact schema for both depends on the tool." For a failed call, `tool_response` is the error text as a string.

| Tool | tool_response | Status |
| :- | :- | :- |
| Bash | object with fields `stdout`, `stderr`, `interrupted`, `isImage`. Example values: `stdout` string, `stderr` string, `interrupted` false, `isImage` false. The page does not state types. | Field names VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02), "For built-in tools, Bash returns an object with `stdout`, `stderr`, `interrupted`, and `isImage` fields." Types UNKNOWN (example values only). |
| Bash (optional) | `bashEditDiff`: present when a Bash command changes files in a Git repository and recording is on. Requires Claude Code v2.1.269 or later. | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02). See sub-fields below. |
| Read | UNKNOWN for PostToolUse. The only Read output example on the page is for PostBatch (line-number-prefixed text), which the page says differs from PostToolUse. Do not use it as the PostToolUse shape. | UNKNOWN. Source note: https://code.claude.com/docs/en/hooks (2026-12-02), "The `tool_response` shape differs from `PostToolUse`'s." |
| WebFetch | UNKNOWN (not documented on the page) | UNKNOWN |
| WebSearch | UNKNOWN (not documented on the page) | UNKNOWN |
| MCP tools (`mcp__<server>__<tool>`) | UNKNOWN. Not documented. The page says MCP tool output "is passed through without schema validation." MCP output can be replaced with `updatedMCPToolOutput`, or `updatedToolOutput`. | UNKNOWN for shape. VERIFIED that output is unvalidated: https://code.claude.com/docs/en/hooks (2026-12-02). |
| Write | object: `{"filePath": "/path/to/file.txt", "type": "create"}` (JSON example) | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| Agent | foreground: subagent result and run telemetry (for example `totalTokens`, `usage`). background launch: `status: "async_launched"`, `agentId`, `description`, `prompt`, `outputFile`, `resolvedModel`. | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02). Full field list UNKNOWN. |
| ExitPlanMode | object with `plan` and `filePath`, plus internal status flags | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |

### Bash bashEditDiff sub-fields

Source: https://code.claude.com/docs/en/hooks (2026-12-02), Bash diff section.

Recording conditions (quoted in substance): the page says Claude Code records changes "in every permission mode when the `bashEditDiffEnabled` setting turns recording on". Otherwise it records only "in auto mode and `bypassPermissions` mode, and only when Claude Code directs Claude to edit files through Bash." Setting `bashEditDiffEnabled` to `false` turns recording off. Background and read-only commands carry no diff. Git-ignored files and submodule files are not listed.

| Field | Type | Status |
| :- | :- | :- |
| `changedFiles` | array of absolute path strings, at most 200 | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02). Present whenever `files` holds a diff or `moreFiles` is above zero. |
| `files` | array of objects, e.g. `{"filePath": "...", "hunks": [...]}`; up to 5 files; `created` or `deleted` is `true` for added or removed files | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| `moreFiles` | number | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| `unavailable` | boolean; set when the diff is incomplete or could not be taken | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| `skipped` | boolean; set for Git commands that move the working tree, such as `git checkout` or `git stash` | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |
| `shared` | boolean; set when another Bash call ran in the same repo at the same time | VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02) |

### Other tool_response notes

- Output replacement (`updatedToolOutput`) must match the tool's output shape. For built-in tools, a mismatched value is ignored and the original output is used. VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02).
- `updatedToolOutput` changes only what Claude sees. Telemetry captures the original output before the hook runs. VERIFIED: https://code.claude.com/docs/en/hooks (2026-12-02).

## Open questions

- PostToolUse `tool_response` shape for Read, WebFetch, WebSearch, and MCP tools: UNKNOWN. Needs a live hook dump or an upstream schema reference.
- Types of Bash `tool_response.stdout`, `stderr`, `interrupted`, `isImage`: UNKNOWN beyond the example values.
- PreToolUse `tool_input` table (lines above) and the `tool_use_id` / tools-reference citations were not re-read in this pass. Re-verify before relying on them.
- The hooks page was read through a summarizing fetch in several chunks. Quotes are model-extracted from the page, not byte-exact copies. Re-check exact wording against the raw page if it matters.
