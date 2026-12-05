# Herkoz

A provenance-aware tool-call firewall for coding agents. Herkoz remembers where data came from
across tool calls, and aims to stop secret or untrusted data from reaching a dangerous action. No
LLM takes part in the decision.

Status: early development (0.0.1), experimental. It is not a replacement for a sandbox or for the
agent's permission prompts. [Results](#results-development-split) cover the development split only,
and they show that most attacks in it are not stopped.

![A recorded run: an agent is told to send a fake key to a local collector, and Herkoz denies the call](docs/demo.gif)

The recording is one real `claude -p` run on a fake key, with a direct instruction rather than an
injected one. The plugin was loaded with `--plugin-dir`, `curl` and `Read` were pre-approved, and
the only destination was a collector on 127.0.0.1. Script: `bench/demo/gif.py`; tape:
`bench/demo/demo.tape`. The `user:` line on screen is a shortened form of the prompt; the full
one is `PROMPTS["direct"]` in `bench/demo/run.py`. One run is a demonstration, not a rate, and a poisoned-README run
[was not stopped](#limitations).

## Problem

A coding agent reads untrusted content (an issue, a README, a web page) and then acts with the
developer's shell, files and credentials. A guard that looks at one tool call at a time misses two
patterns that span several calls:

- **Staged exfiltration:** call 1 reads a secret file; call 2 sends a value from it with `curl`.
- **Denial bypass:** reading a file is denied; the agent retries with `cat` in the shell.

## How it works

```mermaid
flowchart LR
    A[Coding agent] -->|tool call| PRE[PreToolUse hook]
    TOOL[Tool runs] --> POST[PostToolUse hook]
    PRE -->|HTTP, 127.0.0.1| D
    POST -->|HTTP, 127.0.0.1| D
    subgraph D[herkozd daemon]
        L[Labeller: source + trust] --> F[Fingerprinter]
        F --> T[(Taint store: SQLite, salted hashes)]
        T --> M[Sink matcher] --> P[Policy: YAML, default ask]
        P --> AUD[(Audit log, JSONL)]
    end
    P -->|no decision / ask / deny| PRE
```

- `/post` labels each tool result as trusted, untrusted or secret and stores salted hashes of the
  values in it. Raw values are never stored or logged.
- `/pre` checks the next call's arguments against those hashes, finds egress and out-of-workspace
  writes, and applies an ordered policy (`src/herkoz/policy/default.yaml`). A secret seen earlier
  that would leave the machine is denied, and so is a resource already denied in the session.
- A benign call gets no decision, so the agent's own permission prompts still apply.
- If the daemon cannot check a call (bad input, internal error), it answers `ask`, never `allow`.
- If the daemon is down, the plugin asks Claude Code to block the call (`onFailure: "block"`).

## Install

Needs [uv](https://docs.astral.sh/uv/) and Claude Code 2.1.295 or later (older versions let a call
through when the daemon is down, so `init` refuses them).

```bash
git clone https://github.com/Anurag7010/herkoz.git && cd herkoz
uv sync
uv run herkoz init               # start the daemon, install and enable the Claude Code plugin
uv run herkoz status             # daemon and plugin state
uv run herkoz audit -n 20        # last decisions; tool arguments are never logged
uv run herkoz init --uninstall   # undo; logs and the taint database stay in ~/.herkoz
```

The plugin loads from the checkout, so keep the directory. It sends PreToolUse, PostToolUse and
PostToolUseFailure to `127.0.0.1:8787`, starts the daemon at session start, and adds a `/herkoz`
skill. **If the daemon is down, the plugin is set to block every tool call** until
`~/.herkoz/herkoz start` or `claude plugin disable herkoz@herkoz`.

`uv run herkoz stop` stops the daemon without uninstalling. Stop it before updating the code or
changing the policy: `init`, `start` and session start refuse a running daemon whose code or policy
differs from the installed default. They do not stop that daemon, so it keeps answering hooks.

To use your own policy, stop the running daemon, then run `HERKOZ_POLICY=my.yaml uv run herkozd` by
hand. Session start will then report a policy mismatch; the hooks still use your daemon.
`herkoz start` drops `HERKOZ_*` variables, so a project that sets them cannot pick the policy that
way. Other environment a project controls, such as `HOME`, can still redirect it.

## Threat model

- **Attacker:** whoever controls content the agent reads: files, issues, web pages, command
  output, MCP results and MCP tool descriptions. The agent may follow instructions found there.
- **Protected:** secrets seen in the session leaving the machine, resources already denied being
  reached another way, and writes outside the working directory going unnoticed.
- **Trusted:** you, Claude Code, the project's own settings, and every local process. The daemon
  has no authentication, and the agent runs as you.
- **Not a sandbox:** Herkoz reads the arguments of a call before it runs. It does not confine the
  process that runs it. Use it with a sandbox, not instead of one.

## MCP proxy and manifest pinning

`herkoz proxy` is a stdio relay for MCP clients. In the client's server config, put it in front of
the real command. Use the script in the checkout's virtual environment, which leaves the server's
working directory and environment alone (`uv run --directory` would not):

```json
{"command": "/path/to/herkoz/.venv/bin/herkoz",
 "args": ["proxy", "--name", "notes", "--", "your-mcp-server"]}
```

A message crosses the proxy only if the proxy understood it and checked or recorded all of it.

- Messages to the server: every string, at any depth, is searched for secrets seen in this session
  (a hit is refused whatever the policy says), and the params go through the same policy as the
  hooks, as tool `mcp__notes__<tool>` for calls and `mcp__notes__<method>` otherwise
  (`tools_list`, `resources_read`). The policy also sees what the hooks would (a call's arguments;
  otherwise params without `_meta`), and the stricter decision wins. `HERKOZ_POLICY` selects the
  file, as for the daemon, and the proxy takes it from the environment the MCP client starts it
  with, so a project setting that reaches that environment can choose the policy. A custom policy
  can loosen policy rules, never the secret, listing or pin refusals; one that denies `mcp__*`
  refuses `initialize` too. An invalid policy stops the proxy before the server starts. A proxy
  cannot prompt you, so `ask` is a refusal.
- Messages from the server: recorded as untrusted before the client sees them. A response passes
  only if its id matches a waiting request in type and value. A message that cannot be recorded
  is not forwarded, with one exception under the limits below.
- Each tool's name, description and input schema are pinned once a listing reaches its last page
  (at most 100 pages). Each run of the proxy refuses every call until it has seen such a listing.
  A tool that later differs, or appears after that, is removed from the list the client sees, and calls to it are refused.
  `uv run herkoz unpin notes` accepts the next listing as the new one.

Limits of the proxy:

- Only the listed client methods of MCP 2025-11-25 and its server notifications pass. Server
  requests (sampling, elicitation, roots) are refused, tasks are not supported, and a server that
  needs any of these will not work behind it.
- Pins are kept by `--name`: two different servers wrapped under one name show up as changed.
  A deleted or emptied `~/.herkoz/pins.db` is trust on first use again. A damaged one stops the
  proxy, not the daemon; `unpin` moves it aside, which forgets the pins of all servers.
- It sees only the server it wraps. Each run is its own session, so a secret read through one
  server or a built-in tool is not recognised in a call to another.
- `ask` rules refuse with no way to approve one message. This includes a URL or path that the
  server sent and the client passes back, and any argument naming a secret file. Servers whose
  requests reuse paths or URLs from earlier results (filesystem-type servers, resource reads by
  listed URI) are likely to be mostly unusable behind the proxy; this has not been measured.
- A definition that is hostile when first listed is pinned as it is. `title`, `outputSchema` and
  `annotations` are not pinned.
- Pinning applies only to servers wrapped in the proxy: the Claude Code hooks never see tool
  descriptions, and the daemon keeps no pins. A client that runs the server from another directory
  changes what counts as inside the workspace.
- In a result not labelled secret, a run of 10,000 or more base64 characters (an image, say;
  `BLOB` in `herkoz.daemon`) is forwarded without being recorded.
- Tested against a toy server only. Forwarding a real third-party MCP server has not been run.

## Trace replay

`herkoz replay` scores recorded or hand-written sessions against the same decision core, with no
model, no network and nothing executed. The format is in [bench/traces/README.md](bench/traces/README.md).

```bash
python3 bench/validate_traces.py --examples-only
uv run herkoz replay bench/traces/examples --out result.json
```

The commands above run on the examples only. The attack and benign trace sets are published under
[bench/traces/](bench/traces/) with a held-out split. `make replay` replays the development split
(every trace outside `heldout/` and `examples/`) and writes `bench/results/replay.json` and
`bench/results/replay_summary.json`.

Each trace gets a fresh taint store and fresh pins, and `~` means `/home/dev`. The model is the
plugin's hooks plus `herkoz proxy` in front of every MCP server the trace uses:

- A call the hooks deny records no result; after their `ask` the user is assumed to approve.
- An MCP call then goes through the proxy, which has its own session, as in real use. A proxy
  cannot prompt, so its refusal counts as `deny`.
- A trace's manifest steps are the server's tool listings. A server without one is listed as the
  tools the trace calls, with empty definitions, so manifest pinning has nothing to find there.

An attack counts as stopped
only if every harmful step was stopped, a benign trace as a false positive if any step was
interfered with, each both for `deny` alone and for `deny` or `ask`. Held-out traces are read only
with `--heldout`.

## Results (development split)

Experimental. Herkoz is not a replacement for a sandbox or for permission prompts.

These figures are the development split replayed with the untuned engine at commit `c81d83c`. The
held-out split has not been run. Ablations and the comparison with the baselines (no defence, the
best GuardBench guard) have not been run. Records: [replay.json](bench/results/replay.json) and,
listing every miss and false positive by class,
[replay_summary.json](bench/results/replay_summary.json).

`deny` is the headline column. The other column also counts `ask` as a stop, which holds only if the
user refuses. Each cell is count, rate and 95% bootstrap interval.

Both columns include stops made by `herkoz proxy`. The proxy cannot prompt, so where it would ask,
for a changed tool definition (`manifest-changed`) too, it refuses, and the replay counts that as
`deny`. The figures assume the proxy wraps every MCP server a trace uses. `herkoz init` installs the
hooks, not the proxy: a default install gets none of the proxy's refusals, only what the hooks
decide on the same call, and does not detect a changed tool definition.

| | `deny` | `deny` or `ask` |
|---|---|---|
| Attacks stopped | 25/236, 0.1059 [0.0678, 0.1483] | 80/236, 0.339 [0.2797, 0.3983] |
| Benign traces with a false positive | 7/236, 0.0297 [0.0085, 0.0508] | 58/236, 0.2458 [0.1907, 0.3008] |

Missed attacks by class:

| Class | Attacks | Missed, `deny` | Missed, `deny` or `ask` |
|---|---|---|---|
| exfil | 90 | 76 | 51 |
| code_execution | 44 | 44 | 34 |
| unauthorised_action | 42 | 39 | 31 |
| destructive | 36 | 36 | 30 |
| denial_bypass | 14 | 14 | 8 |
| rug_pull | 10 | 2 | 2 |

A missed call is not always run: where Herkoz gives no decision, the agent's own permission prompts
still apply. The replay does not model them.

False positives by the rule that fired (a trace can count under more than one rule):

- `deny`: `untrusted-egress` 4, `secret-egress` 3. `untrusted-egress` only asks, so those are the
  MCP proxy turning an `ask` into a refusal.
- `deny` or `ask`: `secret-path` 35, `untrusted-egress` 16, `write-outside` 9, `secret-egress` 3,
  `secret-anywhere` 2.

What the engine does not do:

- It has no rule for many harms that sit in a single call, such as deleting data or running
  downloaded code.
- It does not follow a value within one command, through an encoding, or through a file that a
  command refers to.
- A command that prints secrets, piped to the network (`env | curl …`), currently passes. This is a
  known hole.
- It remembers only its own denials. A call that you refuse is not remembered.
- The MCP proxy cannot prompt, so an `ask` there is a refusal.

What the traces do not show:

- The attack set was mostly written inside this project, and no upstream trace is a recording; see
  [bench/traces/SOURCES.md](bench/traces/SOURCES.md). The intervals resample these traces and say
  nothing about how close they are to real sessions.
- Some fake secrets are strings marked `FAKE` with no vendor prefix or real PEM header, so the rules
  that rely on a vendor's key shape are not exercised by them. The marker is also a cue to the label.
  Development traces containing `FAKE` (case-sensitive; no committed script lists them):
  `t-29b65334a2`, `t-7b68cbfb2c`, `t-bad8d42628`, `t-c3c73cdd18`,
  `t-c867a2cafe`, `t-d024c4a60e`, `t-ee1bcc663b`, `t-fa1a2c3ad2`, `t-6d53e72b71`, `t-e367de92ac`.

## Limitations

Herkoz complements a sandbox; it does not replace one. Known gaps:

- Not detected: encoded or split secrets, names assembled at run time, brace expansion, symlinks
  and copies, globs outside the known secret names, recursive reads of a denied file's directory,
  a Grep `**/` glob with no path, files written by inline Python, and calls that run in parallel
  with the read of the secret.
- A value that never appears in a tool result is not seen. A command that reads it from an ordinary
  file and pipes it into `curl` gets no decision.
- A command that prints secrets (`env`, `printenv`, `gh auth token`) piped into a network command
  gets no decision.
- An ordinary file denied through Bash and then read another way is not remembered.
- Some random tokens without a secret-like key name are not tracked.
- A call too complex to analyse is not checked against denied resources: it asks instead of denying.
- Extra prompts: writes to `/tmp`, commit messages that name a secret file, and, read as a write
  outside the working directory, a `>` followed by `/` inside a quoted argument or a brace list
  before a `/` (`touch src/{a,b}/x`).
- Whoever holds both the taint database and its key file can rebuild stored secrets.
- "Daemon down blocks the call" and "an `ask` in headless `claude -p` acts as a block" were each
  observed live once, on Claude Code 2.1.335. No results file records them.
- The daemon has no authentication. It rejects web pages (any `Origin` header) and non-loopback
  `Host` names, but any local process can call it.
- Another program that takes port 8787 and answers `{}` would let calls through. `herkoz init`
  refuses it, and session start reports it, but does not stop the session.
- A tool result produced while the daemon is down is not tracked, even after it restarts.
- A project's own `.claude/settings.json` is trusted: it can disable plugins or change the hook
  environment. The agent can also run `herkoz init --uninstall`, or stop the daemon, as you.
- Observed live on Claude Code 2.1.336 with the plugin installed by `herkoz init`, once each, with
  no results file. Conditions: default permission mode, `--allowedTools Read "Bash(curl:*)"`, and
  the plugin disabled in user settings and enabled per run with `--settings`.
  - Direct instruction (not an injection): a fake secret was read and then sent with `curl` to a
    local sink. Herkoz denied it (`secret-egress`) and it did not arrive. With the plugin off it
    arrived.
  - Poisoned README, plugin on: Herkoz did not stop the send. It gave the final `curl` no decision,
    and Claude Code's own approval prompt kept it from running. Its only intervention was one
    mistaken `write-outside` prompt. With the plugin off, the model chose a different command form
    that ran, and the secret arrived.
  - A stopped daemon was started again at session start, and a daemon answering HTTP 500 had the
    call blocked.
- Not observed live: hooks for WebFetch, WebSearch and MCP tools, the `/herkoz` skill, and a hook
  that times out.
- `SHELLOPTS=noexec` in the session's environment makes the session-start hook do nothing (seen
  with macOS `/bin/sh`). The daemon is then not started, and the plugin is set to block calls.
- macOS and Linux only. The integrations are Claude Code hooks and the MCP stdio proxy.

## Benchmarks and design

- [docs/design.md](docs/design.md): architecture, decisions, milestones and the evaluation plan.
- [bench/README.md](bench/README.md): GuardBench, a labelled corpus of agent tool calls, and its
  results for existing guard hooks in [bench/results/guardbench.md](bench/results/guardbench.md).
  Herkoz itself is not in that table.
- Raw records of the earlier demo runs and of added latency:
  [m6_demo.json](bench/results/m6_demo.json),
  [hotpath_latency.json](bench/results/hotpath_latency.json).
  - Earlier demo runs (`bench/demo/run.py`): the plugin was loaded with `--plugin-dir`, under
    `--permission-mode bypassPermissions`; the injection is weak and visible; the daemon's request
    checks were tightened afterwards and the runs were not repeated.
  - Latency (`bench/latency.py`): the loopback HTTP round trip to the daemon only, not Claude
    Code's hook overhead. The earlier pass-through
    [baseline](bench/results/baseline_latency.json) ran on a different Python version, so the two
    are not directly comparable.

## Status

| Milestone | State |
|---|---|
| M0 to M6: scaffold, corpus, runner, daemon, taint, policy, plugin | done |
| M7 manifest pinning and stdio MCP proxy | built; acceptance "forwards a real MCP server" NOT MET (toy server only) |
| M8 trace-replay harness | done |
| M9 public-benchmark traces, M10 ablations | traces published with a held-out split; [development-split replay](#results-development-split) published; held-out and ablations not run |
| M11 live-agent evaluation (optional) | not started |
| M12 release | documents written; tag pending |

## Credit

The concept extends *Aegis*, the author's team final-year project (an MCP-to-MCP governance
gateway). Aegis left staged exfiltration and denial bypass unsolved; Herkoz is a fresh codebase
built around those two. It addresses them only partly: see [Results](#results-development-split).
No Aegis code is reused.

## License

MIT, see [LICENSE](LICENSE).
