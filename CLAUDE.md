# Herkoz — rules for Claude Code

Read `SPEC.md` before any task. It is the source of truth for scope.

## Principles

- Deterministic security core. No LLM call may decide allow/ask/deny.
- Light: stdlib `sqlite3`, no Docker, no databases or model servers to run.
- Never log or store raw secret values; store salted hashes of fingerprints.
- Default decision is **ask**. Unreachable daemon → configurable, default ask.
- Every metric comes from a script in `bench/` writing to `bench/results/`.
  Never type a number into the README by hand.

## Commands

```bash
uv sync                      # install
uv run pytest -q             # offline tests (must stay < 10 s, no network)
uv run ruff check . && uv run ruff format --check .
uv run herkozd               # start daemon on 127.0.0.1:8787
uv run herkoz replay bench/traces/<set>   # deterministic eval
make bench                   # full benchmark → bench/results/
```

## Layout

```
src/herkoz/{daemon,labeller,fingerprint,store,sinks,policy,pinning,proxy,cli}/
plugin/            Claude Code plugin (hooks.json, skill)
bench/corpus/      GuardBench labelled commands and calls (JSONL)
bench/traces/      replayable attack + benign traces (JSONL)
bench/results/     generated, committed
tests/
```

## Testing rules

- Every bug fix lands with a regression test named after the bug.
- Property tests (`hypothesis`) for the fingerprinter and path normaliser.
- Security-critical paths (sink matcher, policy precedence, fail-closed
  behaviour) need tests for both the allow and the block side.
- Offline suite never touches the network.

## Definition of done (per task)

Tests green, ruff clean, CI green, docs updated if behaviour changed, and the
acceptance criterion from SPEC.md's milestone table demonstrated in the PR
description.

## Token discipline

Read only the files a task needs. Prefer `rg` over opening files. Keep
subagents to explicit file lists in separate worktrees.
