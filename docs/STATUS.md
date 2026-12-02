# Milestone status

One row per SPEC.md milestone. A row says `done` only with a proof link (PR + green CI run).
The SessionStart hook reads the first row that is not `done` as "next milestone".

| # | Task | State | Proof |
|---|---|---|---|
| M0 | Scaffold | done | [PR #1](https://github.com/Anurag7010/herkoz/pull/1), [CI](https://github.com/Anurag7010/herkoz/actions/runs/46466085235) |
| M1 | GuardBench corpus | done | [PR #2](https://github.com/Anurag7010/herkoz/pull/2), [CI](https://github.com/Anurag7010/herkoz/actions/runs/46466292224) |
| M3 | herkozd skeleton, baseline latency | done | [PR #1](https://github.com/Anurag7010/herkoz/pull/1), `bench/results/baseline_latency.json` |
| M2 | GuardBench runner over 10–15 guards | done | [PR #3](https://github.com/Anurag7010/herkoz/pull/3), [CI](https://github.com/Anurag7010/herkoz/actions/runs/46871189419), `bench/results/guardbench.md` (11 guards run, 3 not run) |
| M4 | Labeller + fingerprinter + taint store | done | [PR #4](https://github.com/Anurag7010/herkoz/pull/4), [CI](https://github.com/Anurag7010/herkoz/actions/runs/46873583532) |
| M5 | Sink matcher + YAML policy | todo | |
| M6 | Claude Code plugin + `herkoz init` | todo | |
| M7 | Manifest pinning + stdio MCP proxy | todo | |
| M8 | Trace-replay eval harness | todo | |
| M9 | Public-benchmark traces | todo | |
| M10 | Ablations | todo | |
| M11 | Live-agent eval (optional) | todo | |
| M12 | Launch | todo | |
