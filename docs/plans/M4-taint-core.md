# Plan: M4 labeller + fingerprinter + taint store

Status: proposed, awaiting approval (2026-12-02). Branch: `m4-taint-core` (from `main`).

Acceptance (SPEC.md §6, verbatim): "Property tests; a secret read in call 1 is detected in call 2
arguments, including substrings".

Demonstration: `tests/test_taint_m4.py` sends call 1 = `Read .env` → result `API_KEY=sk-...` and
call 2 = a `curl` whose arguments contain (a) the whole secret, (b) a 12+ char substring of it, and
(c) a benign command. (a) and (b) report a hit; (c) reports none. The PR shows the pytest output.

## Scope (library only, no daemon wiring)

1. **`labeller`**: `label(tool_name, tool_input, cwd) -> Label(source, trust)`.
   - `secret`: reading `.env*`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`, `.netrc`,
     `credentials`, `.aws/credentials`. Covers Read and Bash `cat`/`head`/`tail`/`less` on those files.
   - `untrusted`: WebFetch, WebSearch, and MCP tools on a configurable untrusted list.
   - Everything else is `trusted`.
   - Includes `normalise_path` (expand `~`, resolve against cwd, normpath). It is purely
     string-based and never touches the filesystem.
2. **`fingerprint`**: `extract(text, trust) -> set[Fingerprint(kind, value)]`. Kinds:
   - secret-shaped tokens: known prefixes (`AKIA`, `ghp_`, `github_pat_`, `sk-`, `xox[bp]-`,
     PEM blocks) plus a Shannon-entropy check on 16+ char tokens.
   - `KEY=VALUE` values from secret files, whatever their entropy.
   - URLs and domains, emails, file paths.
   - every 12-char shingle of each secret value; secrets shorter than 12 chars match as a whole
     token only.

   `matches(args_text, hashes)` shingles the arguments and looks each one up.
3. **`store`**: stdlib `sqlite3`, one file, rows keyed by `session_id`. A random salt is created
   once per store file. Each fingerprint is stored as `HMAC-SHA256(salt, value)` with its kind,
   trust, source and `tool_use_id`. **No raw values are ever written.**
4. **Tests**:
   - `hypothesis` property tests: every 12-char substring of a stored secret is detected; random
     text that shares no 12-char window does not hit; `normalise_path` is idempotent and handles
     `..` and `~` consistently.
   - Labeller tests for both outcomes: `.env` → secret, `README.md` → trusted.
   - Store test: after a run, no raw secret appears in the DB bytes.
   - The acceptance test above.

## Will NOT build in M4

- Wiring into `/pre` or `/post`, and the PostToolUse `tool_response` fields: that is M5, where
  the sink matcher consumes this. The `tool_response` shape is UNKNOWN until docs-verifier
  records it.
- The denied-resources table (it has no consumer until M5), YAML config, and allow/ask/deny
  decisions.

## Risks

- Entropy threshold: too low raises false positives on hashes and UUIDs, too high misses
  secrets. It is tuned only on dev fixtures, never on heldout.
- Shingle rows grow with secret length (~len−11 rows per secret), which is fine for `.env`
  files. Shingling is capped at 4 KB per secret value.
- No new dependencies (`hypothesis` is already a dev dependency).

## Changes after security review (2026-12-02)

- Secrets are stored whole plus as **non-overlapping** 12-char windows. Overlapping windows could
  be chained back into the secret from the store file and its salt. Any substring of 23+ chars
  (2×12−1) is still detected. Shorter substrings are detected only when they hit an aligned window.
- MCP tools default to `untrusted` unless their server is listed in `trusted_mcp`. This is
  stricter than SPEC §4 ("MCP-marked-untrusted"): fail closed.
- Unknown tools and non-dict input are labelled `untrusted`.
- Labelled `secret`:
  - Grep when any of its values names a secret path or keyword;
  - secret-printing commands (`printenv`, `gh auth token`, ...) and secret keywords in Bash;
  - secret file names, matched case-insensitively and including more names.
- Fingerprinting:
  - `KEY=VALUE` handles inline comments and JSON keys.
  - For URL/DSN values, only the embedded password is stored.
  - Token prefixes need a word boundary.
- The store uses a lock for daemon threads. Known limit: anyone who can read the 0600 store file
  can brute-force low-entropy secrets offline.
