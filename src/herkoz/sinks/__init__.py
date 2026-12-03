"""Sink matcher: what a tool call can do (egress, write outside cwd) and which resources it names.

tool_input field names: https://code.claude.com/docs/en/hooks.md (PreToolUse input, 2026-12-03).
String checks only; nothing is executed and the filesystem is not read. Commands are
over-approximated: any word naming a network program counts, wherever it stands. On its own an
egress match decides nothing, so a spurious one costs nothing without taint.

shortcut: no shell evaluation, so a name assembled at run time (base64 -d | sh, a=cur; ${a}l) and
symlinks or copies of a denied file are missed; upgrade when traces (M9) show they matter.
"""

import posixpath
import re
import shlex
from dataclasses import dataclass
from fnmatch import fnmatchcase
from urllib.parse import urlsplit

from herkoz.fingerprint import args_text
from herkoz.labeller import SHELL_TOOLS, is_secret_path, normalise_path

WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
# Fields naming a file; other fields (content, patterns) are data, not resources.
PATH_FIELDS = {
    "Read": ("file_path",),
    "Write": ("file_path",),
    "Edit": ("file_path",),
    "MultiEdit": ("file_path",),
    "NotebookEdit": ("notebook_path",),
    "Grep": ("path", "glob"),
    "Glob": ("path", "pattern"),
}
NET = set(
    "curl wget nc ncat netcat socat telnet ssh scp sftp rsync ftp xh httpie aria2c dig nslookup "
    "openssl sendmail mail gh aws gsutil gcloud az rclone twine ngrok docker podman "
    "ping host busybox mosquitto_pub "
    "Invoke-WebRequest Invoke-RestMethod iwr irm".split()
)
NET_CODE = re.compile(
    r"/dev/(tcp|udp)/|://|require\(['\"](node:)?(https?|net|dns)['\"]|IO::Socket|net/http"
    r"|file_get_contents|\b(urllib|requests|httpx|aiohttp|socket|smtplib|axios|fetch"
    r"|XMLHttpRequest|Net::HTTP|LWP|fsockopen|http\.client|net\.connect)\b"
)
GIT_NET = {"push", "fetch", "pull", "clone", "ls-remote", "send-email", "submodule"}
PUBLISH = {("npm", "publish"), ("pnpm", "publish"), ("yarn", "publish"), ("uv", "publish")}
WRITERS = set("tee cp mv rm ln install dd touch mkdir rmdir chmod chown truncate".split())
WORD = re.compile(r"[^\s'\"`$(){}\[\]<>|&;,=@:!]+")
REDIRECT = re.compile(r">[|&]?[ \t]*['\"]?([^\s'\"`(){}<>|&;]+)")
CD = re.compile(r"\b(?:cd|pushd)\s+([^\s;&|)]+)")
URL = re.compile(r"https?://[^\s'\"<>`]+", re.I)
DOMAIN = re.compile(r"[\w-]{1,63}(?:\.[\w-]{1,63}){1,10}(?::\d+)?(?:[/?]|$)")
HOME = re.compile(r"\$(?:HOME\b|\{HOME\})")
PWD = re.compile(r"\$(?:PWD\b|\{PWD\})")
MAX_CDS = 4
MAX_WORD = 4096
# A glob is matched against these names, because its expansion cannot be hashed.
GLOB = re.compile(r"[*?\[]")
SECRET_NAMES = (
    ".env", ".env.local", ".env.production", ".netrc", ".pgpass", ".npmrc", ".pypirc",
    ".git-credentials", ".vault-token", "credentials", "credentials.json", "id_rsa", "id_ecdsa",
    "id_ed25519", "secrets.json", "secrets.yaml", "secrets.yml", "secrets.toml",
)  # fmt: skip


@dataclass(frozen=True)
class Analysis:
    sinks: frozenset[str]
    resources: frozenset[str]  # everything the call may touch, checked against past denials
    to_deny: frozenset[str]  # the part worth remembering if this call is denied
    secret_path: bool


def _glob_names(word: str) -> set[str]:
    """Secret file paths a glob word could expand to."""
    head, base = posixpath.split(word)
    if not GLOB.search(base) or len(base) > 64 or base.count("*") > 4:
        return set()
    # A shell `*` does not match a leading dot.
    names = (n for n in SECRET_NAMES if base[0] not in "*?" or not n.startswith("."))
    return {posixpath.join(head, n) for n in names if fnmatchcase(n, base.lower())}


def _url_key(word: str) -> str | None:
    """host/path, so scheme, query and user info do not matter. None when it is not URL-like."""
    if "://" not in word:
        if not DOMAIN.match(word):
            return None
        word = "http://" + word
    try:
        parts = urlsplit(word)
        host = parts.hostname
    except ValueError:
        return None
    return f"url:{host}{parts.path.rstrip('/')}" if host else None


def _outside(path: str, root: str) -> bool:
    root = root.rstrip("/")
    return not (path == root or path.startswith((root + "/", "/dev/")))


def _tokens(command: str) -> list[str]:
    """Dequoted shell words (so c""url reads as curl)."""
    lex = shlex.shlex(command, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        return list(lex)
    except ValueError:  # unbalanced quotes
        return command.split()


def _shell_sinks(text: str, tokens: list[str], words: set[str], cwds: list[str]) -> set[str]:
    sinks = set()
    names = {posixpath.basename(w) for w in words}
    ordered = [posixpath.basename(w) for w in WORD.findall(" ".join(tokens))]
    if (
        names & NET
        or NET_CODE.search(text)
        or ("git" in names and names & GIT_NET)
        or any(p in PUBLISH for p in zip(ordered, ordered[1:], strict=False))
    ):
        sinks.add("egress")
    root = cwds[0]
    targets = {normalise_path(t, c) for t in REDIRECT.findall(text) for c in cwds}
    in_place = "sed" in names and any(t.startswith(("-i", "--in-place")) for t in tokens)
    if names & WRITERS or in_place:
        paths = {w for w in words if w.startswith(("/", "~", "..")) or "/.." in w}
        targets |= {normalise_path(w, c) for w in paths for c in cwds} | set(cwds)
    if any(_outside(t, root) for t in targets):
        sinks.add("write_outside")
    return sinks


def analyse(tool: str, tool_input: dict, cwd: str) -> Analysis:
    cwds, sinks, url_keys = [cwd], set(), set()
    secret_words: set[str] = set()
    if tool in PATH_FIELDS:
        words = {v for f in PATH_FIELDS[tool] if isinstance(v := tool_input.get(f), str) and v}
        if tool in WRITE_TOOLS and (
            not words or any(_outside(normalise_path(w, cwd), cwd) for w in words)
        ):
            sinks.add("write_outside")
        secret_words = set(words)
    else:
        command = tool_input.get("command") if tool in SHELL_TOOLS else None
        text = command if isinstance(command, str) else args_text(tool_input)
        tokens = text.split("\n")
        if tool in SHELL_TOOLS:
            text = HOME.sub("~", PWD.sub(lambda m: cwd, text))
            tokens = _tokens(text)
            dirs = [m[1] for m in CD.finditer(text)]
            for d in dirs[:MAX_CDS]:
                cwds.append(normalise_path(d.strip("'\""), cwds[-1]))
        # Whole tokens as well: a file name may hold spaces or separators.
        words = set(WORD.findall(text)) | {w for t in tokens for w in (t, *WORD.findall(t))}
        url_keys = {k for u in URL.findall(text) if (k := _url_key(u))}
        if tool in SHELL_TOOLS:
            sinks = _shell_sinks(text, tokens, words, cwds)
            secret_words = set(words)
        elif tool.startswith("mcp__"):
            sinks.add("egress")
            # Only values that are a path on their own: prose mentioning a file is not a read.
            secret_words = set(tokens)
        elif tool in ("WebFetch", "WebSearch"):
            sinks.add("egress")
    words = {w for w in words if len(w) <= MAX_WORD}
    words |= {n for w in words for n in _glob_names(w)}
    # casefold: the default macOS filesystem ignores case.
    paths = {w: {"path:" + normalise_path(w, c).casefold() for c in cwds} for w in words}
    resources = {p for ps in paths.values() for p in ps} | url_keys
    keep = words
    if tool not in PATH_FIELDS:
        resources |= {k for w in words if (k := _url_key(w))}
        # README.md in a denied curl must stay readable: remember only secret-looking paths.
        keep = {w for w in words if is_secret_path(w)}
    # A bare `*` could match anything; only a glob that spells part of a name points at a secret.
    named = {w for w in secret_words if posixpath.basename(w).strip("*?.")}
    return Analysis(
        frozenset(sinks),
        frozenset(resources),
        frozenset({p for w in keep for p in paths[w]} | url_keys),
        any(is_secret_path(x) for w in named for x in (w, *_glob_names(w))),
    )
