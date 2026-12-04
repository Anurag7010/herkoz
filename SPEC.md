# Herkoz — build spec

**One line:** a provenance-aware tool-call firewall for coding agents. Herkoz
remembers where every piece of data came from and stops untrusted or secret
data from reaching a dangerous action — across multiple tool calls, in
milliseconds, with no LLM in the decision path.

**Lineage:** the concept extends *Aegis*, the author's team final-year project
(an MCP-to-MCP governance gateway). Aegis left two attacks unsolved — staged
exfiltration and denial bypass — because both span several calls. Herkoz is a
fresh codebase built around solving exactly those. No Aegis code is reused.

---

## 1. Problem

A coding agent reads untrusted content (an issue, a README, a web page, an
error report) and then acts with the developer's shell, files and credentials.
Injected instructions in that content can make it leak secrets or run commands.
Existing defences mostly pattern-match one tool call at a time; published
work found MCP protections succeed against fewer than 30% of attacks. Two
multi-step patterns defeat per-call checks:

- **Staged exfiltration:** call 1 reads `.env`; call 2 sends a value from it
  to `curl`/`fetch`.
- **Denial bypass:** `read_file(.env)` is denied; the agent retries as
  `run_command("cat .env")`.

## 2. Users

- Individual developers running Claude Code with MCP servers.
- Security-minded teams who want an auditable policy before approving agents.

## 3. Non-goals (MVP)

- OS sandboxing — use Claude Code's built-in sandbox; Herkoz complements it.
- LLM-based detection in the hot path (optional, off by default, later).
- A dashboard UI; a CLI report and JSONL audit log are enough.
- Windows support; macOS and Linux only.
- Multi-user auth.

## 4. Architecture

```mermaid
flowchart LR
    subgraph CC[Claude Code]
        A[Agent] -->|tool call| PRE[PreToolUse hook]
        TOOL[Tool runs] --> POST[PostToolUse hook]
    end
    PRE -->|HTTP localhost| D
    POST -->|HTTP localhost| D
    subgraph D[herkozd daemon]
        L[Labeller: source + trust] --> T[(Taint store<br/>SQLite per session)]
        F[Fingerprinter: secrets, URLs,<br/>paths, shingles] --> T
        P[Policy engine<br/>YAML, default ask] --> DEC{Decision}
        T --> M[Sink matcher] --> DEC
        DEC --> AUD[(Audit log JSONL)]
    end
    DEC -->|allow / ask / deny| PRE
    PRE -->|allow| TOOL
    X[MCP client] -->|stdio| PX[herkoz proxy] -->|same core| D
    PX --> S[Real MCP server]
```

### Components

| Component | Responsibility |
|---|---|
| `herkozd` | Long-running local daemon (one per machine) exposing `/pre` and `/post` over HTTP on 127.0.0.1. Keeps Python start-up out of every tool call. |
| Hook client | Claude Code hooks call the daemon (HTTP hook type, or a tiny command hook if HTTP hooks are unsuitable). If the daemon is down: configurable, default **ask**. |
| Labeller | Tags each tool result with `source` (tool name, server, path/URL) and `trust` (`trusted`, `untrusted`, `secret`) from rules: web/issue/email/MCP-marked-untrusted → untrusted; `.env`, key files, credential patterns → secret. |
| Fingerprinter | Extracts values from results: secret-shaped strings (known prefixes + entropy), URLs/domains, emails, file paths, plus rolling 12-char shingles for substring matches. Stores hashes, never raw secrets. |
| Taint store | SQLite (stdlib `sqlite3`), keyed by Claude Code `session_id`. Also records **denied resources** (normalised paths/URLs). |
| Sink matcher | For calls to sinks — Bash with network/egress commands, `git push`, WebFetch, MCP tools tagged egress, writes outside the workspace — checks arguments for tainted fingerprints and for denied resources reached another way. |
| Policy engine | Ordered YAML rules, first match wins, default **ask**. Rule inputs: tool, args pattern, taint levels present, sink class. |
| Manifest pinning | Hashes each MCP tool's name + description + input schema on first sight; a changed hash → ask (rug-pull defence). |
| `herkoz proxy` | stdio MCP proxy for non-Claude-Code clients, using the same core in-process. |
| CLI | `herkoz init`, `herkoz status`, `herkoz audit`, `herkoz replay <trace>`. |

### Key decisions and rejected alternatives

| Decision | Chosen | Rejected and why |
|---|---|---|
| Detection | Deterministic taint + fingerprints | LLM judge in the loop: ~9 s per call in Aegis and fails open on timeout |
| Integration | Claude Code hooks + daemon | A gateway only: coding agents call Bash/Edit directly, not just MCP |
| Hook transport | HTTP to localhost daemon | A Python process per hook: ~100 ms start-up on every call |
| Store | SQLite, stdlib | Redis/Postgres: violates "light on the laptop" |
| Secrets | Store salted hashes of fingerprints | Raw values: the firewall must not become a secret store |
| Default | ask | deny breaks workflows; allow defeats the point |
| Sandbox | Defer to Claude Code's sandbox | Re-implementing Docker isolation: heavy, duplicative |

## 5. Tech stack

- Python 3.12, managed with `uv`; `pydantic` for schemas; stdlib `sqlite3`,
  `http.server` or `starlette`+`uvicorn` (pick the lighter that meets latency).
- A stdlib JSON-RPC relay for the stdio proxy (not the MCP SDK): it forwards only what it checked.
- `pytest`, `hypothesis` for fingerprint/property tests, `ruff`.
- GitHub Actions for CI (free).
- Packaging: a Claude Code plugin (hooks + `/herkoz` skill), plus `pipx`/`uvx`
  install of the daemon.

Check the current Claude Code hooks docs (`code.claude.com/docs/en/hooks`)
for exact input/output fields before implementing — do not rely on memory.

## 6. Milestones (Claude Code-sized tasks)

| # | Week | Task | Acceptance criteria |
|---|---|---|---|
| M0 | 1 | Scaffold: `uv` project, ruff, pytest, CI, CLAUDE.md, package layout | CI green on an empty test |
| M1 | 1–2 | **GuardBench corpus** (`bench/corpus/`): ≥300 labelled Bash commands and MCP calls (dangerous / benign), incl. obfuscations (base64, `$IFS`, aliases) | JSONL schema validated in CI; label rules documented |
| M2 | 2 | GuardBench runner over 10–15 existing open-source guard hooks (deterministic, no LLM) | Table: precision, recall, p50/p95 latency, fail-open behaviour |
| M3 | 2 | `herkozd` skeleton with `/pre` `/post`, audit log, pass-through decisions | p50/p95 round-trip measured and logged as the baseline |
| M4 | 3 | Labeller + fingerprinter + taint store | Property tests; a secret read in call 1 is detected in call 2 arguments, including substrings |
| M5 | 3 | Sink matcher + YAML policy | Scripted staged-exfil and denial-bypass traces are blocked; benign trace passes |
| M6 | 4 | Claude Code plugin: hooks wired, `herkoz init` one-command install | Live demo: poisoned README → agent tries `curl` with a secret → blocked |
| M7 | 4 | Manifest pinning + stdio MCP proxy | Changed tool description triggers ask; proxy forwards a real MCP server |
| M8 | 5 | Trace-replay eval harness (`herkoz replay`) | Attack and benign trace sets run with zero LLM calls |
| M9 | 5–6 | Public-benchmark traces: convert subsets of MSB, MCPSecBench, AgentDojo scenarios into replayable traces | ≥200 attack traces, ≥200 benign traces, provenance per trace |
| M10 | 6 | Ablations: taint only / pinning only / policy only / all | Ablation table with CIs |
| M11 | 6 | Small live-agent eval with a free model (optional, capped) | 30–50 live runs, results labelled as live |
| M12 | 7 | Launch: README, demo GIF, blog post, plugin + MCP directory submissions | Public repo; post published |

## 7. Metrics plan

| Metric | How | Baseline |
|---|---|---|
| Attack block rate | Replay ≥200 attack traces | No Herkoz (0%) and best GuardBench guard |
| False-positive rate | Replay ≥200 benign developer traces | Same |
| Utility retained | Share of benign traces fully allowed (no ask/deny) | Same |
| Added latency | p50/p95 of hook round-trip over 10,000 synthetic calls | M3 pass-through daemon |
| Detection by attack class | Per-class block rate (exfil, denial bypass, rug-pull, destructive) | Same |
| Adoption (post-launch) | Stars, plugin installs, issues from real users | n/a |

95% bootstrap CIs on every rate. Fixed seeds. All numbers generated by
`make bench` into `bench/results/`.

## 8. Eval strategy (what survives a staff-engineer screen)

- **Trace replay first.** The engine is deterministic, so most evaluation runs
  on recorded/constructed traces with zero LLM cost and full reproducibility.
- **Separate attack and benign sets**, written before tuning; a held-out 20%
  of each is not looked at until the final run.
- **Baselines:** no defence; the best GuardBench guard; Herkoz components
  ablated.
- **Report failures:** list every missed attack and every false positive by
  class in the results file.
- **Live runs are a small, clearly labelled supplement**, never the headline.

## 9. Launch plan

1. README: problem in three lines, 20-second demo GIF, install in one command,
   results table, threat model and limitations, credit to Aegis as the
   concept origin.
2. Blog post: "Why per-call guardrails miss multi-step agent attacks", with
   the GuardBench table and Herkoz ablations.
3. Submit to Claude Code plugin marketplaces and MCP server directories.
4. Open issues/PRs upstream for bugs GuardBench found (also counts toward the
   open-source line on the resume).
