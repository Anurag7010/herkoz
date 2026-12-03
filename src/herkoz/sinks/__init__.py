"""Sink matcher: what a tool call can do (egress, write outside cwd) and which resources it names.

tool_input field names: https://code.claude.com/docs/en/hooks.md (PreToolUse input, 2026-12-03).
String checks only; nothing is executed and the filesystem is not read. Commands are
over-approximated: any word naming a network program counts, wherever it stands. On its own an
egress match decides nothing, so a spurious one costs nothing without taint.

shortcut: no shell evaluation, so a name assembled at run time (base64 -d | sh, a=cur; ${a}l, brace
expansion), symlinks or copies of a denied file, globs outside SECRET_NAMES and recursive reads of
a denied file's directory are missed; upgrade when traces (M9) show they matter.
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
    "ping host busybox mosquitto_pub http https lynx w3m "
    "invoke-webrequest invoke-restmethod iwr irm".split()
)
NET_CODE = re.compile(
    r"/dev/(tcp|udp)/|://|require\(['\"](node:)?(https?|net|dns)['\"]|IO::Socket|net/http"
    r"|file_get_contents|-rsocket|\b(urllib|requests|httpx|aiohttp|socket|smtplib|ftplib|telnetlib|imaplib|poplib|axios|fetch"
    r"|XMLHttpRequest|Net::HTTP|LWP|fsockopen|http\.client|net\.connect)\b"
)
GIT_NET = {"push", "fetch", "pull", "clone", "ls-remote", "send-email", "submodule", "remote"}
PUBLISH = {("npm", "publish"), ("pnpm", "publish"), ("yarn", "publish"), ("uv", "publish")}
WRITERS = set(
    "rsync scp clone tee cp mv rm ln install dd touch mkdir rmdir chmod chown truncate".split()
)
WORD = re.compile(r"[^\s'\"`$(){}\[\]<>|&;,=@:!]+")
REDIRECT = re.compile(r">[|&]?[ \t]*['\"]?([^\s'\"`(){}<>|&;]+)")
FETCHERS = set("curl wget tar unzip aria2c".split())
OUT_FLAG = re.compile(
    r"\s(?:-[a-zA-Z]{0,6}[oOPCd]|--(?:output|output-dir|output-document|directory"
    r"|directory-prefix))[ =]?['\"]?([~/.][^\s'\"();&|]*)"
)
CD = re.compile(
    r"(?:\b(?:cd|pushd)(?:\s+-[^\s/]*)*\s+|\s(?:-C|--chdir|--directory)[ =]\s{0,9})([^\s;&|()<>]+)"
)
URL = re.compile(r"https?://[^\s'\"<>`]+", re.I)
DOMAIN = re.compile(r"[\w-]{1,63}(?:\.[\w-]{1,63}){1,10}(?::\d+)?(?:[/?]|$)")
REMOTE = re.compile(r"(?<![\w.@-])[\w.@-]{1,200}:[/~]\S*")
TILDE_PWD = re.compile(r"(?<![^\s=:'\"])~\+")
HOME = re.compile(r"\$(?:HOME\b|\{HOME\})")
PWD = re.compile(r"\$(?:PWD\b|\{PWD\})")
MAX_CDS = 16
MAX_CHARS = 8_000_000  # of path text built from words x directories
MAX_TEXT = 256 * 1024
LOOPBACK = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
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


UNKNOWN = Analysis(frozenset({"egress", "write_outside"}), frozenset(), frozenset(), True)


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
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if not host:
        return None
    path = posixpath.normpath("/" + parts.path.lstrip("/"))
    port_part = f":{port}" if port not in (None, 80, 443) else ""
    return f"url:{host.rstrip('.')}{port_part}{path}".rstrip("/")


def _secret(path: str) -> bool:
    """A secret file, or a directory of them (~/.aws)."""
    return is_secret_path(path) or is_secret_path(path + "/x")


def _names_secret(word: str) -> bool:
    """The word alone names a secret, so a `cd ~/.aws` does not make every word one."""
    return _secret(normalise_path(word, "/"))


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
    names = {posixpath.basename(w).lower() for w in words}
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
        # The path of a URL or of host:/path is not a local path.
        parts = (REMOTE.sub(" ", URL.sub(" ", part)) for part in (text, *tokens))
        paths = {w for part in parts for w in WORD.findall(part)}
        paths = {w for w in paths if w.startswith(("/", "~", "..")) or "/.." in w}
        targets |= {normalise_path(w, c) for w in paths for c in cwds} | set(cwds)
    if names & FETCHERS:
        targets |= {normalise_path(t, c) for t in OUT_FLAG.findall(text) for c in cwds}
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
        if tool == "Grep" and len(words) == 2:
            words.add(posixpath.join(tool_input["path"], tool_input["glob"].split("/")[-1]))
        secret_words = set(words)
    else:
        command = tool_input.get("command") if tool in SHELL_TOOLS else None
        text = command if isinstance(command, str) else args_text(tool_input)
        if len(text) > MAX_TEXT:
            raise ValueError("input too large")
        tokens = text.split("\n")
        if tool in SHELL_TOOLS:
            text = text.replace("\\\n", "")
            if len(text) + text.count("$") * len(cwd) + text.count("~+") * len(cwd) > MAX_TEXT:
                raise ValueError("command too large")
            text = HOME.sub("~", TILDE_PWD.sub(lambda m: cwd, PWD.sub(lambda m: cwd, text)))
            # Quotes stripped too: shlex gives up on input such as `c''url # don't`.
            tokens = _tokens(text) + re.sub(r"[\"'\\]", "", text).split()
            here = cwd
            for m in CD.finditer(text):
                flag = m[0].lstrip().startswith("-")  # `git -C x` does not move the shell
                if flag and m[1].isdigit():  # `grep -C 3`
                    continue
                d = normalise_path(m[1].strip("'\""), here)
                here = here if flag else d
                if d not in cwds:
                    cwds.append(d)
                if len(cwds) > MAX_CDS:
                    raise ValueError("too many directory changes")
        # Whole tokens as well: a file name may hold spaces or separators.
        words = set(WORD.findall(text)) | {w for t in tokens for w in (t, *WORD.findall(t))}
        size = len(cwds) * sum(map(len, words)) + len(words) * sum(map(len, cwds))
        if size > MAX_CHARS:
            raise ValueError("too many paths")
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
    keep = words if tool not in ("Grep", "Glob") else {w for w in words if _names_secret(w)}
    if tool not in PATH_FIELDS:
        resources |= {k for w in words if (k := _url_key(w))}
        # README.md in a denied curl must stay readable: remember only secret-looking paths.
        keep = {w for w in words if _names_secret(w)}
        if tool.startswith("mcp__"):  # prose may mention a file or link; only whole values count
            keep &= set(tokens)
            url_keys = {k for t in tokens if URL.fullmatch(t) and (k := _url_key(t))}
        url_keys = {k for k in url_keys if k[4:].split("/")[0].split(":")[0] not in LOOPBACK}
    # A bare `*` could match anything; only a glob that spells part of a name points at a secret.
    named = {w for w in secret_words if posixpath.basename(w).strip("*?.")}
    named = {x for w in named for x in _glob_names(w)} | secret_words
    secret_path = any(
        _secret(normalise_path(w, c)) for w in named if len(w) <= MAX_WORD for c in cwds
    )
    return Analysis(
        frozenset(sinks),
        frozenset(resources),
        frozenset({p for w in keep for p in paths[w]} | url_keys),
        secret_path,
    )
