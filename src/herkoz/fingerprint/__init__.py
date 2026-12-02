"""Fingerprinter: extract matchable values from tool results and candidate values from arguments.

A secret is stored whole plus as non-overlapping SHINGLE-char windows. Every window of the
arguments is checked, so any substring of at least MIN_SUBSTRING chars is found. Windows do not
overlap on purpose: overlapping hashes could be chained back into the secret one character at
a time by anyone holding the store file and its salt. Values leave this module only to be
hashed by the store.
"""

import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urlsplit

SHINGLE = 12
MIN_SUBSTRING = 2 * SHINGLE - 1  # shortest substring guaranteed to contain a stored window
MIN_SECRET = 6  # shorter values ("true", "3000") would match everywhere
MAX_SECRET = 4096

PREFIXED = re.compile(
    r"(?<![A-Za-z0-9_-])(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}"
    r"|sk-[A-Za-z0-9_-]{16,}|xox[abpr]-[A-Za-z0-9-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----.+?-----END [A-Z ]*PRIVATE KEY-----)",
    re.S,
)
TOKEN = re.compile(r"[A-Za-z0-9+/_\-.]{20,}={0,2}")  # "=" only as base64 padding
HEX = re.compile(r"[0-9a-fA-F]+")
# KEY=VALUE, KEY: VALUE, and quoted JSON/YAML keys ("password": "...").
KV = re.compile(
    r"""^\s*(?:export\s+)?["']?([A-Za-z_][A-Za-z0-9_.-]*)["']?\s*[=:]\s*(.*?)\s*,?\s*$""", re.M
)
SECRET_KEY = re.compile(r"KEY|TOKEN|SECRET|PASS|PWD|AUTH|CRED|PRIVATE|DSN", re.I)
URL = re.compile(r"https?://[^\s'\"<>`]+")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
PATH = re.compile(r"(?:~|\.{1,2})?/[\w.\-/]+")
SPLIT = re.compile(r"[\s'\"=&;|,(){}\[\]<>`$:@/]+")


@dataclass(frozen=True)
class Fingerprint:
    kind: str  # secret | url | domain | email | path
    value: str


def entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def looks_random(tok: str) -> bool:
    # Pure hex (git SHAs, digests) is excluded: too common in benign output.
    return (
        len(tok) >= 20
        and not HEX.fullmatch(tok)
        and any(c.isdigit() for c in tok)
        and any(c.isalpha() for c in tok)
        and entropy(tok) >= 3.5
    )


def _kv_value(raw: str) -> str:
    if raw[:1] in ("'", '"'):
        return raw[1:].split(raw[0], 1)[0]
    return raw.split(" #", 1)[0].strip()


def _kv_secrets(key: str, val: str) -> set[str]:
    if "://" in val:  # URL/DSN: only embedded credentials are secret, the rest is generic text
        try:
            pw = urlsplit(val).password
        except ValueError:
            pw = None
        return {pw} if pw and len(pw) >= MIN_SECRET else set()
    if len(val) >= MIN_SECRET and (SECRET_KEY.search(key) or looks_random(val)):
        return {val}
    return set()


def extract(text: str, trust: str) -> set[Fingerprint]:
    """Fingerprints of one tool result. Entropy and KEY=VALUE rules apply to secret results only."""
    out = {Fingerprint("secret", m.group()) for m in PREFIXED.finditer(text)}
    if trust == "secret":
        out |= {Fingerprint("secret", t) for t in TOKEN.findall(text) if looks_random(t)}
        for key, raw in KV.findall(text):
            out |= {Fingerprint("secret", v) for v in _kv_secrets(key, _kv_value(raw))}
        # Plain paths/URLs in a secret file (PATH=/usr/bin) would taint benign args as secret.
        return {f for f in out if len(f.value) <= MAX_SECRET}
    for u in URL.findall(text):
        out.add(Fingerprint("url", u))
        if host := urlsplit(u).hostname:
            out.add(Fingerprint("domain", host))
    out |= {Fingerprint("email", e) for e in EMAIL.findall(text)}
    out |= {Fingerprint("path", p) for p in PATH.findall(text) if len(p) > 1}
    return {f for f in out if len(f.value) <= MAX_SECRET}


def stored_windows(value: str) -> set[str]:
    """Non-overlapping windows kept in the store (see module docstring)."""
    return {value[i : i + SHINGLE] for i in range(0, len(value) - SHINGLE + 1, SHINGLE)}


def all_windows(text: str) -> set[str]:
    return {text[i : i + SHINGLE] for i in range(len(text) - SHINGLE + 1)}


def args_text(tool_input) -> str:
    """All string leaves of tool_input, newline-joined (JSON escaping would break windows)."""
    if isinstance(tool_input, str):
        return tool_input
    if isinstance(tool_input, dict):
        return "\n".join(args_text(v) for v in tool_input.values())
    if isinstance(tool_input, list):
        return "\n".join(args_text(v) for v in tool_input)
    return ""


def candidates(text: str) -> set[str]:
    """Every value in call arguments that could equal a stored fingerprint or window.

    shortcut: matches literal text only; base64/hex-encoded or split-up secrets are missed,
    upgrade with decode passes when the sink matcher (M5) needs them.
    """
    out = all_windows(text) | {t for t in SPLIT.split(text) if t}
    for u in URL.findall(text):
        out.add(u)
        if host := urlsplit(u).hostname:
            out.add(host)
    out |= set(EMAIL.findall(text)) | set(PATH.findall(text))
    return out
