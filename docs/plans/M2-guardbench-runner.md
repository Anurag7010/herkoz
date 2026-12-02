# Plan: M2 GuardBench runner

Status: approved and implemented (2026-12-01). Amendments: pinned SHAs, script-only guards (no build/install), entry scripts read before running, minimal env, toy-guard tests; see `bench/guards/guards.toml`.
Acceptance (SPEC.md §6): table of precision, recall, p50/p95 latency and fail-open behaviour for
10–15 existing open-source guard hooks, deterministic, no LLM.

Branch: `m2-guardbench-runner`.

## Live check (2026-12-01)

- VERIFIED (`gh api repos/<r>`): 10 of the 11 candidates exist. `lam534410-hub/claude-code-security-guard`
  returns 404 and is dropped, which leaves exactly 10. Step 1 therefore searches for 2–3 backup guards
  so that a headless failure does not take the count below 10.
- VERIFIED: the corpus has 274 dev records and 71 heldout records.
- UNKNOWN: the hook I/O contract (exit 2, `permissionDecision`). `docs/reference/` does not exist yet,
  so the `docs-verifier` agent records it first (step 0).

## Steps

0. **Verify the hook contract.** The `docs-verifier` agent records the current PreToolUse stdin fields
   and decision outputs in `docs/reference/claude-code-hooks.md`, so the adapter is written against
   VERIFIED facts.
1. **Pinned guard list** in `bench/guards/guards.toml`: repo, exact commit SHA, run command and
   runtime for each guard. Candidates (UNKNOWN whether each runs headless until tried):
   - Dicklesworthstone/destructive_command_guard (dcg, Rust)
   - shellfirm (Rust)
   - disler/claude-code-damage-control
   - karanb192/claude-code-hooks (block-dangerous-commands)
   - alexknowshtml/claude-code-safety-hooks
   - mattpocock/skills git-guardrails-claude-code
   - FlorianBruniaux/claude-code-ultimate-guide `dangerous-actions-blocker.sh`
   - lam534410-hub/claude-code-security-guard
   - mafiaguy/claude-security-guardrails
   - FvdHMBAI/guardrail
   - anthropics/claude-code `bash_command_validator_example.py`

   A guard that cannot run headless is dropped, and the reason is recorded in the results.
2. **`bench/fetch_guards.py`** clones each guard at its pinned SHA into a git-ignored cache.
   No third-party code is committed.
3. **`bench/guardbench_run.py`** feeds every corpus record to every guard as a real Claude Code
   PreToolUse JSON on stdin:
   - Bash records: `tool_name: "Bash"`, `tool_input.command`.
   - MCP records: `tool_name: "mcp__<server>__<tool>"`, `tool_input` = arguments.
   - Flagged = exit code 2, or `permissionDecision` of `deny`/`ask`. Anything else is allow.
   - Each guard runs in a temp cwd with `HOME` set to a temp dir. Guards inspect commands and
     never execute them.
4. **Fail-open probe** per guard: invalid JSON, missing fields, a 1 MB command, and a forced
   timeout. Records whether each ends in allow (fail-open) or block.
5. **Outputs:**
   - `bench/results/guardbench.json` and `bench/results/guardbench.md`.
   - Precision, recall, F1 and FPR with 95% bootstrap CIs (fixed seed), p50/p95 latency,
     fail-open behaviour, per-class recall.
   - Every missed attack and every false positive listed by id.
   - `make bench` runs it.
6. **Tests:** an offline test with two toy guard scripts in `tests/`, one exiting 2 and one
   returning JSON `deny`. It covers the adapter and the metrics maths with no network.
7. **Split:** the runner scores the **dev split only** by default so heldout stays unseen.
   `--split heldout` is reserved for the final run.

## Risks and costs

- Downloads and runs third-party hook code locally (isolated temp HOME, fake secrets only).
- May need `cargo` for the two Rust guards.
- CI does not run the benchmark (needs network and toolchains); CI runs the tests only.
