# Milestone status

One row per SPEC.md milestone. A row says `done` only with a proof link (PR + green CI run).
The SessionStart hook reads the first row that is not `done` as "next milestone".

| # | Task | State | Proof |
|---|---|---|---|
| M0 | Scaffold | done | [PR #1](https://github.com/Anurag7010/herkoz/pull/1), [CI](https://github.com/Anurag7010/herkoz/actions/runs/46466085235) |
| M1 | GuardBench corpus | done | [PR #2](https://github.com/Anurag7010/herkoz/pull/2), [CI](https://github.com/Anurag7010/herkoz/actions/runs/46466292224) |
| M3 | herkozd skeleton, baseline latency | done | [PR #1](https://github.com/Anurag7010/herkoz/pull/1), `bench/results/baseline_latency.json` |
| M2 | GuardBench runner over 10–15 guards | built on branch `m2-guardbench-runner`, no PR yet | [plan](plans/M2-guardbench-runner.md), `bench/results/guardbench.md`: 11 guards run, 3 not run (dcg, shellfirm: Rust build; damage-control: pyyaml/npm install), dev split 274 records; highest recall security-guardrails 0.267 [0.199, 0.342] (F1 0.412), FPR 0.000–0.250 |
| M4 | Labeller + fingerprinter + taint store | todo | |
| M5 | Sink matcher + YAML policy | todo | |
| M6 | Claude Code plugin + `herkoz init` | todo | |
| M7 | Manifest pinning + stdio MCP proxy | todo | |
| M8 | Trace-replay eval harness | todo | |
| M9 | Public-benchmark traces | todo | |
| M10 | Ablations | todo | |
| M11 | Live-agent eval (optional) | todo | |
| M12 | Launch | todo | |
