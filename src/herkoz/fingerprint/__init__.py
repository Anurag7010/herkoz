"""Fingerprinter: extract matchable values from tool results and candidate values from arguments.

Secrets are matched whole and by every SHINGLE-char window, so a substring of a secret copied
into a later call is still found. Values leave this module only to be hashed by the store.
"""

import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urlsplit

SHINGLE = 12
MIN_SECRET = 6  # shorter values ("true", "3000") would match everywhere
MAX_SECRET = 4096

PREFIXED = re.compile(
    r"AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|sk-[A-Za-z0-9_-]{16,}"
    r"|xox[abpr]-[A-Za-z0-9-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----.+?-----END [A-Z ]*PRIVATE KEY-----",
    re.S,
)
TOKEN = re.compile(r"[A-Za-z0-9+/_\-.=]{20,}")
HEX = re.compile(r"[0-9a-fA-F]+")
KV = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*[=:]\s*(.*?)\s*$", re.M)
SECRET_KEY = re.compile(r"KEY|TOKEN|SECRET|PASS|PWD|AUTH|CRED|PRIVATE|DSN|_URL$", re.I)
URL = re.compile(r"https?://[^\s'\"<>`]+")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
PATH = re.compile(r"(?:~|\.{1,2})?/[\w.\-/]+")
SPLIT = re.compile(r"[\s'\"=&;|,(){}\[\]<>`$]+")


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


def extract(text: str, trust: str) -> set[Fingerprint]:
    """Fingerprints of one tool result. Entropy and KEY=VALUE rules apply to secret results only."""
    out = {Fingerprint("secret", m.group()) for m in PREFIXED.finditer(text)}
    if trust == "secret":
        out |= {Fingerprint("secret", t) for t in TOKEN.findall(text) if looks_random(t)}
        for key, val in KV.findall(text):
            val = val.strip("'\"")
            if len(val) >= MIN_SECRET and (SECRET_KEY.search(key) or looks_random(val)):
                out.add(Fingerprint("secret", val))
        # Plain paths/URLs in a secret file (PATH=/usr/bin) would taint benign args as secret.
        return {f for f in out if len(f.value) <= MAX_SECRET}
    for u in URL.findall(text):
        out.add(Fingerprint("url", u))
        if host := urlsplit(u).hostname:
            out.add(Fingerprint("domain", host))
    out |= {Fingerprint("email", e) for e in EMAIL.findall(text)}
    out |= {Fingerprint("path", p) for p in PATH.findall(text) if len(p) > 1}
    return {f for f in out if len(f.value) <= MAX_SECRET}


def shingles(value: str) -> set[str]:
    return {value[i : i + SHINGLE] for i in range(len(value) - SHINGLE + 1)}


def args_text(tool_input) -> str:
    """All string leaves of tool_input, newline-joined (JSON escaping would break shingles)."""
    if isinstance(tool_input, str):
        return tool_input
    if isinstance(tool_input, dict):
        return "\n".join(args_text(v) for v in tool_input.values())
    if isinstance(tool_input, list):
        return "\n".join(args_text(v) for v in tool_input)
    return ""


def candidates(text: str) -> set[str]:
    """Every value in call arguments that could equal a stored fingerprint or shingle.

    shortcut: matches literal text only; base64/hex-encoded or split-up secrets are missed,
    upgrade with decode passes when the sink matcher (M5) needs them.
    """
    out = shingles(text) | {t for t in SPLIT.split(text) if t}
    out |= {h for u in URL.findall(text) if (h := urlsplit(u).hostname)}
    return out
