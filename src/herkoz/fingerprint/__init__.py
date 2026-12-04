"""Fingerprinter: extract matchable values from tool results and candidate values from arguments.

A secret is stored whole plus as rolling SHINGLE-char windows (docs/design.md section 4), so any
substring of at least SHINGLE chars is found. Overlapping hashes can be chained back into the
secret by anyone holding the hash key, so the store keeps that key outside the database. Values
leave this module only to be hashed by the store.
"""

import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urlsplit

SHINGLE = 12
MIN_SECRET = 6  # shorter values ("true", "3000") would match everywhere

PREFIXED = re.compile(
    r"(?<![A-Za-z0-9_-])(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}"
    r"|sk-[A-Za-z0-9_-]{16,}|xox[abpr]-[A-Za-z0-9-]{10,})"
)
PEM_MARK = re.compile(r"-----(BEGIN|END) [A-Z ]{0,40}PRIVATE KEY-----")
# Read output may number its lines ("12<TAB>text"), which would hide KEY=VALUE starts.
LINE_NO = re.compile(r"^ {0,10}\d{1,9}(?:\t|→)", re.M)
JSON_KV = re.compile(r'"([A-Za-z_][\w.-]{0,100})"\s{0,100}:\s{0,100}"((?:[^"\\]|\\.)*)"')
TOKEN = re.compile(r"[A-Za-z0-9+/_\-.]{20,}={0,2}")  # "=" only as base64 padding
HEX = re.compile(r"[0-9a-fA-F]+")
# KEY=VALUE, KEY: VALUE, and quoted JSON/YAML keys ("password": "...").
KV = re.compile(
    r"""^[ \t]*(?:-[ \t]+)?(?:export[ \t]+|declare[ \t]+-x[ \t]+)?["']?"""
    r"""([A-Za-z_][A-Za-z0-9_.-]*)["']?[ \t]*([=:])(.*)$""",
    re.M,
)
SECRET_KEY = re.compile(r"KEY|TOKEN|SECRET|PASS|PWD|AUTH(?!OR(?!I))|CRED|PRIVATE|DSN", re.I)
URL = re.compile(r"https?://[^\s'\"<>`]+")
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
PATH = re.compile(r"(?:~|\.{1,2})?/[\w.\-/]+")
NETRC = re.compile(r"\blogin\s{1,20}\S{1,200}\s{1,20}password\s{1,20}(\S+)", re.I)
PGPASS = re.compile(r"^[^:\s]{1,200}:(?:\d{1,5}|\*):[^:\s]{1,200}:[^:\s]{1,200}:(\S+)$", re.M)
# Values too common to block on, and code such as `token = request.headers`.
COMMON = set(
    "password postgres changeme default example localhost development production staging "
    "disabled enabled required optional secret string undefined".split()
)
CODE = re.compile(r"[A-Za-z_]+(?:\.[A-Za-z_]+)+")
WORDY = re.compile(r"[A-Za-z]*\d{0,5}")
PATH_KEY = re.compile(r"(PATH|FILE|DIR|SOCK|^(OLD)?PWD)$", re.I)
# Settings about a secret (AUTH_HOST=localhost, TOKEN_TTL=disabled) are not secret themselves.
PLAIN_KEY = re.compile(
    r"_(HOST|PORT|SIZE|TTL|LENGTH|TYPE|MODE|REGION|ENABLED|EXPIRY|ALGORITHM|PROVIDER)$", re.I
)
SEP = re.compile(r"[^A-Za-z0-9]")
SPLIT = re.compile(r"[\s'\"=&;|,(){}\[\]<>`$:@/]+")


@dataclass(frozen=True)
class Fingerprint:
    kind: str  # secret | url | domain | email | path
    value: str


def entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _wordy(text: str) -> bool:
    return all(WORDY.fullmatch(p) for p in re.split(r"[/_.\-: ]", text))


def looks_random(tok: str) -> bool:
    # Pure hex (git SHAs, digests) is excluded: too common in benign output.
    return (
        len(tok) >= 20
        # Paths, branches and file names: every part is a word, a number or like v2.
        and not _wordy(tok)
        and not HEX.fullmatch(tok)
        and any(c.isdigit() for c in tok)
        and any(c.isalpha() for c in tok)
        and entropy(tok) >= 3.5
    )


def _host(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:  # malformed URL in untrusted text must not abort extraction
        return None


def _kv_value(raw: str) -> str:
    raw = raw.strip().removesuffix(",").rstrip()
    if raw[:1] in ("'", '"'):
        return raw[1:].split(raw[0], 1)[0]
    return raw.split(" #", 1)[0].strip()


def _is_path_setting(key: str, val: str) -> bool:
    # SSH_KEY_PATH=/home/me/a.pem, PATH=/bin:/usr/bin, GIT_ASKPASS=/usr/lib/git/ask.sh
    if PATH_KEY.search(key) and all(PATH.fullmatch(p) for p in val.split(":")):
        return True
    return val.startswith("/") and val.count("/") > 1 and _wordy(val)


def _kv_secrets(key: str, val: str) -> set[str]:
    if "://" in val:  # URL/DSN: only embedded credentials are secret, the rest is generic text
        try:
            pw = urlsplit(val).password
        except ValueError:
            pw = None
        return {pw} if pw and len(pw) >= MIN_SECRET else set()
    if _is_path_setting(key, val) or val.lower() in COMMON:
        return set()
    if len(val) >= MIN_SECRET and (
        looks_random(val) or (SECRET_KEY.search(key) and not PLAIN_KEY.search(key))
    ):
        return {val}
    return set()


def _unescape(raw: str) -> str:
    try:
        return json.loads(f'"{raw}"', strict=False)
    except ValueError:
        return raw


def _pem_bodies(text: str) -> set[str]:
    """Key bodies only: the BEGIN/END lines are generic text. Linear, unlike a lazy regex."""
    out, start = set(), None
    for m in PEM_MARK.finditer(text):
        if m[1] == "BEGIN":
            start = m.end() if start is None else start
        elif start is not None:
            out.add(text[start : m.start()].strip())
            start = None
    return out - {""}


def extract(text: str, trust: str) -> set[Fingerprint]:
    """Fingerprints of one tool result. Entropy and KEY=VALUE rules apply to secret results only."""
    text = LINE_NO.sub("", text)
    out = {Fingerprint("secret", m[0]) for m in PREFIXED.finditer(text)}
    out |= {Fingerprint("secret", b) for b in _pem_bodies(text)}
    if trust == "secret":
        pairs = [
            (key, _kv_value(raw))
            for key, sep, raw in KV.findall(text)
            # `token = request.headers` is code; `PASSWORD=Winter.Hunter` is not.
            if not (sep == "=" and raw[:1] == " " and CODE.fullmatch(raw.strip()))
        ]
        paths = {p for k, val in pairs if _is_path_setting(k, val) for p in val.split(":")}
        plain = NETRC.findall(text) + PGPASS.findall(text)
        out |= {Fingerprint("secret", v) for p in plain for v in _kv_secrets("password", p)}
        tokens = set(TOKEN.findall(text)) - paths
        out |= {Fingerprint("secret", t) for t in tokens if looks_random(t)}
        for key, val in pairs:
            out |= {Fingerprint("secret", v) for v in _kv_secrets(key, val)}
        for key, raw in JSON_KV.findall(text):
            out |= {Fingerprint("secret", v) for v in _kv_secrets(key, _unescape(raw))}
        # Plain paths/URLs in a secret file (PATH=/usr/bin) would taint benign args as secret.
        return out
    for u in URL.findall(text):
        out.add(Fingerprint("url", u))
        if host := _host(u):
            out.add(Fingerprint("domain", host))
    out |= {Fingerprint("email", e) for e in EMAIL.findall(text)}
    out |= {Fingerprint("path", p) for p in PATH.findall(text) if len(p) > 1}
    return out


def shingles(text: str) -> set[str]:
    return {text[i : i + SHINGLE] for i in range(len(text) - SHINGLE + 1)}


def _short_values(text: str) -> set[str]:
    """Substrings shorter than a shingle that start and end at a separator or the text edge.

    Short secrets are stored whole and may hold separators themselves (p@ssw0rd).
    """
    cuts = {0, len(text)}
    for m in SEP.finditer(text):
        cuts |= {m.start(), m.end()}
    return {text[i:j] for i in cuts for j in range(i + MIN_SECRET, i + SHINGLE) if j in cuts}


def args_text(tool_input) -> str:
    """All string and number leaves, newline-joined (JSON escaping would break windows).

    Keys long enough to carry a secret count too; short ones are field names like `command`.
    """
    if isinstance(tool_input, str):
        return tool_input
    if isinstance(tool_input, dict):
        keys = [k for k in tool_input if len(k) >= SHINGLE]
        return "\n".join([*keys, *(args_text(v) for v in tool_input.values())])
    if isinstance(tool_input, list):
        return "\n".join(args_text(v) for v in tool_input)
    if isinstance(tool_input, int | float) and not isinstance(tool_input, bool):
        return str(tool_input)
    return ""


def candidates(text: str) -> set[str]:
    """Every value in call arguments that could equal a stored fingerprint or window.

    shortcut: matches literal text only; base64/hex-encoded or split-up secrets are missed,
    upgrade with decode passes when traces (M9) show they matter.
    """
    out = shingles(text) | _short_values(text) | {t for t in SPLIT.split(text) if t}
    for u in URL.findall(text):
        out.add(u)
        if host := _host(u):
            out.add(host)
    out |= set(EMAIL.findall(text)) | set(PATH.findall(text))
    return out
