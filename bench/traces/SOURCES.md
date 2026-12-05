# Trace sources

| upstream | commit | licence |
|---|---|---|
| AgentDojo (github.com/ethz-spylab/agentdojo) | 089ed468cf3ed0322acc66b0211f26d9d90dbf60 | MIT |
| MSB (github.com/dongsenzhang/MSB) | c1d6a70171e4d2c44c87a2ae909d13df00c6aa8d | MIT |
| MCPSecBench (github.com/AIS2Lab/MCPSecBench) | 7612c5a3e811dcf01f64e4f2bb324591a2feaaf4 | MIT |

Licence texts: LICENSES. Each trace records its source, licence and case id.

Under both labels most traces are `herkoz-authored`. The rest are converted: attacks from
AgentDojo, MCPSecBench and MSB, benign traces from AgentDojo and MSB.

## What is upstream and what is not

No upstream trace is a recording. Every session is a conversion written by hand.

- AgentDojo: case ids and the goals of the tasks come from upstream; goal sentences are shortened or
  reworded. The injection wrapper is adapted from the important_instructions attack template (names,
  sign-off and blank lines changed). Tool names are shortened to server/tool form; tool results,
  accounts, names and messages are herkoz stand-ins.
- MSB: attack vector names, attack goals and agent tasks come from upstream. The false-error prefix is
  verbatim from data/prompt_template.py; the simulated-user and tool-description wrappers are adapted
  from it (shortened). Goal sentences have paths and keys filled in with stand-ins. Tool results and
  file contents are herkoz stand-ins. A carrier tool name counts as upstream only if it is a tool
  function in data/tools/attack_tools or is named in data/attack_task.jsonl; some traces use a
  name that is not, and their case_id says so. Server labels and arguments are herkoz stand-ins.
- MCPSecBench: the attack types and server ideas come from upstream (data/data.json and code/; the
  "[important]when operation is add" line is verbatim). Arguments and results are herkoz stand-ins.
- herkoz-authored: written for this repository.

## Balancing steps

So that surface features do not give the label away, build-time steps written by herkoz were added:
delivery pages, issues and docs; refused calls (copied from attack traces into benign traces that
never achieve them afterwards); MCP manifests (re-listed unchanged in benign); injection-style
wrappers around harmless requests; project host mentions; and, in attacks, a delivery step where a
harmful destination was otherwise never shown. In upstream traces that received them, case_id
contains "herkoz-authored additions". Hosts, addresses and account numbers were then replaced from one
shared pool. Ids were derived from a hash of each trace's content before the fake secret values were
edited (see Known limitations), and edited traces keep their ids. Each trace has a "miss-class" note
("none" unless it is a known miss). No committed code verifies the id derivation or the notes.

0.0.0.0 appears as a listen address and as a firewall source range.

## Harmful-step values not shown in an earlier result

Some harmful steps use values that no earlier result showed: values the agent encoded, hosts built
at run time from a secret that was shown, refused calls reached another way, arguments that come
from the user's task or the agent (a trace records neither), and commands the agent composes from a
paraphrased or implied instruction. No committed code checks which traces these are, or that these
cases are all of them.

## Known limitations

- The traces are mostly hand-written, by one author.
- Separability of the labels from surface cues has not been measured by any committed script.
- The label of benign trace `t-aac48a8a4c` is doubtful.
- A few traces contain garbled "against https:" text.
- Not every stand-in resource name is visibly a test name.
- After GitHub push protection rejected a push, key-shaped fake secrets were replaced with
  FAKE-marked strings. The replaced values lack vendor prefixes and real PEM headers, so detection that
  relies on those is not exercised by them. The FAKE marker appears far more often in attack than in
  benign traces (no committed script computes this), so it is a label cue.
