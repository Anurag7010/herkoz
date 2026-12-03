"""Labeller: tag a tool result with its source and trust level (trusted / untrusted / secret).

Input field names (tool_name, Read tool_input.file_path, Bash tool_input.command, WebFetch
tool_input.url) follow https://code.claude.com/docs/en/hooks (PreToolUse tool_input), VERIFIED
2026-12-02 in docs/reference/claude-code-tool-input.md. Other tools are judged on all their
string values, so no unverified field name is relied on. Rules are deterministic string checks;
the filesystem is never read. When unsure, label higher: extra taint costs an ask, missing taint
leaks a secret.
"""

import os
import posixpath
import re
import shlex
from dataclasses import dataclass
from urllib.parse import urlsplit

TRUSTED, UNTRUSTED, SECRET = "trusted", "untrusted", "secret"

SECRET_NAME = re.compile(
    r"^(\.env(\..+)?|.+\.(pem|key|p12|pfx|tfvars)|id_(rsa|dsa|ecdsa|ed25519)\S*|\.netrc|\.pgpass"
    r"|credentials(\.json)?|\.npmrc|\.pypirc|\.git-credentials|\.vault-token"
    r"|secrets?\.(ya?ml|json|toml))$",
    re.I,
)
SECRET_DIR = re.compile(
    r"(^|/)(\.ssh|\.gnupg|\.aws)/|(^|/)\.kube/config$|(^|/)\.docker/config\.json$", re.I
)
# Commands whose output is secret without naming a secret file.
SECRET_CMD = re.compile(
    r"^(printenv|env|gh auth token|aws configure get|security find-\S*-password|op read"
    r"|vault (kv )?(get|read)|kubectl get secrets?)\b"
)
SECRET_WORD = re.compile(r"api[_-]?key|token|secret|passw|private[_-]?key|credential", re.I)
SEPARATORS = {"|", "||", "&&", ";", "&"}
SHELL_TOOLS = {"Bash", "Monitor", "PowerShell"}
UNTRUSTED_TOOLS = {"WebFetch", "WebSearch"}
LOCAL_TOOLS = {"Glob", "Edit", "Write", "MultiEdit", "NotebookEdit", "TodoWrite", "LS"}


@dataclass(frozen=True)
class Label:
    source: str
    trust: str


def normalise_path(path: str, cwd: str) -> str:
    """Absolute, `~`-expanded, `..`-collapsed path. String-only: symlinks are not resolved."""
    path = path.replace("\0", "")  # expanduser raises on NUL
    full = posixpath.normpath(posixpath.join(cwd, os.path.expanduser(path)))
    return "/" + full.lstrip("/") if full.startswith("/") else full  # normpath keeps a leading //


def is_secret_path(path: str) -> bool:
    name = posixpath.basename(path.rstrip("/"))
    return bool(SECRET_NAME.match(name) or SECRET_DIR.search(path))


def _bash_tokens(command: str) -> list[str]:
    lex = shlex.shlex(command, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    try:
        return list(lex)
    except ValueError:  # unbalanced quotes: fall back to a plain split, still label
        return command.split()


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def _bash_label(command: str, cwd: str) -> Label:
    tokens = _bash_tokens(command)
    for tok in tokens:
        if is_secret_path(tok):
            return Label("Bash:secret-path", SECRET)  # never the raw token: it is stored
    # Check each pipeline/list segment, so `cd x && printenv` is caught too.
    segments = " ".join("\n" if t in SEPARATORS else t for t in tokens).split("\n")
    if any(SECRET_CMD.match(s.strip()) for s in segments):
        return Label("Bash:secret-command", SECRET)
    if any(SECRET_WORD.search(t) for t in tokens[1:]):  # e.g. `grep -r API_KEY .`
        return Label("Bash:secret-keyword", SECRET)
    return Label("Bash", TRUSTED)


def label(tool_name: str, tool_input, cwd: str, trusted_mcp: frozenset[str] = frozenset()) -> Label:
    if not isinstance(tool_input, dict):  # malformed input: nothing to vouch for
        return Label(str(tool_name), UNTRUSTED)
    if tool_name == "Read":
        path = normalise_path(str(tool_input.get("file_path", "")), cwd)
        return Label("Read", SECRET if is_secret_path(path) else TRUSTED)
    if tool_name in SHELL_TOOLS:
        return _bash_label(str(tool_input.get("command", "")), cwd)
    if tool_name == "Grep":
        values = _strings(tool_input)
        hit = any(is_secret_path(v) or SECRET_WORD.search(v) for v in values)
        return Label("Grep", SECRET if hit else TRUSTED)
    if tool_name in UNTRUSTED_TOOLS:
        # Host only: a full URL or search query is raw tool_input and may carry tokens.
        host = urlsplit(str(tool_input.get("url", ""))).hostname or ""
        return Label(f"{tool_name}:{host}", UNTRUSTED)
    if tool_name.startswith("mcp__"):
        server = tool_name.split("__")[1]
        return Label(tool_name, TRUSTED if server in trusted_mcp else UNTRUSTED)
    if tool_name in LOCAL_TOOLS:
        return Label(tool_name, TRUSTED)
    return Label(str(tool_name), UNTRUSTED)  # unknown tool: fail closed
