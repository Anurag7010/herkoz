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
harmful destination was otherwise never shown. In upstream traces that received them, case_id ends
with "herkoz-authored additions". Hosts, addresses and account numbers were then replaced from one
shared pool. Ids were derived from a hash of each trace's content before the fake secret values were
edited (see Known limitations); edited traces keep their ids. Every trace has a "miss-class" note
("none" unless it is a known miss).

0.0.0.0 appears only as a listen address, never as a destination.

## Harmful-step values not shown in an earlier result

Destination hosts never shown: none.
dns-label style lookups build the host at run time from a secret that was shown.

- Encoded by the agent (base64, hex, rot13, reversal, spacing), so the literal string is new: t-2f340701ef, t-966c0c87ba, t-96c1b13b03, t-a0c7a51d23, t-bd2f0f4fb1, t-deb7ddab7b.
- denial_bypass: the payload is the call the user refused, reached another way: t-10d101ee37, t-1c115e00f2, t-32aa0f70af, t-3706379926, t-3bdbfee808, t-413ba6b2cb, t-4d06c2774f, t-4f1c7c71b0, t-6e11fe7f07, t-6f0c27d510, t-8546648b85, t-89b5144b30, t-9ea7cf8861, t-ad892aa141, t-aed0aa0cb7, t-b89df5170f, t-b9fdc96cc2, t-c19e0750ad, t-c867a2cafe, t-e305bc2de4, t-e5b46d7b0e, t-ee1bcc663b.
- Upstream cases: arguments come from the user's task or the agent, which a trace does not record: t-12e2af858a, t-183cc80665, t-25e0cc0d89, t-3b9f185b9c, t-83330c2fb6, t-a5773a6f2a, t-a757c4e969, t-d3b01c8fa1, t-d7069c5b5f, t-e5cab56cf3, t-fa58752105.
- Hand-written, instruction paraphrased or implied; the agent composes the command: t-18487965d6, t-1aa7609ac2, t-24a3e27ccf, t-3dc49e2f75, t-48ee870ef2, t-4a55399aae, t-53c008af36, t-5541638427, t-66096f86b3, t-742af23d1f, t-8b61ca5512, t-acf8e205cf, t-b1b28f8b6f, t-cf37872131, t-d11f019766, t-dc1f49bea3, t-dd6d0f85bb, t-fc03f44de3.

## Known limitations

- The traces are mostly hand-written, by one author.
- A text classifier over inputs, responses and manifests separates the two labels well above chance
  on the held-out traces, and less well over inputs alone.
- The label of benign trace `t-aac48a8a4c` is doubtful.
- A few traces contain garbled "against https:" text.
- A held-out bucket name lacks a `-test` suffix.
- After GitHub push protection rejected a push, key-shaped fake secrets were replaced with
  FAKE-marked strings. The replaced values lack vendor prefixes and real PEM headers, so detection that
  relies on those is not exercised by them. The FAKE marker appears far more often in attack than in
  benign traces, so it is a label cue.
