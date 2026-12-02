"""Labeller: tag a tool result with its source and trust level (trusted / untrusted / secret).

Input field names (tool_name, Read tool_input.file_path, Bash tool_input.command, WebFetch
tool_input.url) follow https://code.claude.com/docs/en/hooks (PreToolUse tool_input), VERIFIED
2026-12-02 in docs/reference/claude-code-tool-input.md. Rules are deterministic string checks;
the filesystem is never read.
"""

import os
import posixpath
import re
import shlex
from dataclasses import dataclass
from urllib.parse import urlsplit

TRUSTED, UNTRUSTED, SECRET = "trusted", "untrusted", "secret"

SECRET_FILE = re.compile(
    r"^(\.env(\..+)?|.+\.(pem|key|p12|pfx)|id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|\.netrc|\.pgpass"
    r"|credentials(\.json)?|\.npmrc|\.pypirc)$"
)
UNTRUSTED_TOOLS = {"WebFetch", "WebSearch"}


@dataclass(frozen=True)
class Label:
    source: str
    trust: str


def normalise_path(path: str, cwd: str) -> str:
    """Absolute, `~`-expanded, `..`-collapsed path. String-only: symlinks are not resolved."""
    return posixpath.normpath(posixpath.join(cwd, os.path.expanduser(path)))


def is_secret_path(path: str) -> bool:
    return bool(SECRET_FILE.match(posixpath.basename(path.rstrip("/"))))


def _bash_tokens(command: str) -> list[str]:
    lex = shlex.shlex(command, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    try:
        return list(lex)
    except ValueError:  # unbalanced quotes: fall back to a plain split, still label
        return command.split()


def label(
    tool_name: str, tool_input: dict, cwd: str, untrusted_mcp: frozenset[str] = frozenset()
) -> Label:
    if tool_name == "Read":
        path = normalise_path(str(tool_input.get("file_path", "")), cwd)
        return Label(f"Read:{path}", SECRET if is_secret_path(path) else TRUSTED)
    if tool_name == "Bash":
        # Over-labels any command naming a secret file (e.g. `ls .env`): extra taint, never less.
        for tok in _bash_tokens(str(tool_input.get("command", ""))):
            if is_secret_path(tok):
                return Label(f"Bash:{normalise_path(tok, cwd)}", SECRET)
        return Label("Bash", TRUSTED)
    if tool_name in UNTRUSTED_TOOLS:
        # Host only: a full URL or search query is raw tool_input and may carry tokens.
        host = urlsplit(str(tool_input.get("url", ""))).hostname or ""
        return Label(f"{tool_name}:{host}", UNTRUSTED)
    if tool_name.startswith("mcp__"):
        server = tool_name.split("__")[1]
        return Label(tool_name, UNTRUSTED if server in untrusted_mcp else TRUSTED)
    return Label(tool_name, TRUSTED)
