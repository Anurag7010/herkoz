"""Taint store: per-session salted hashes of fingerprints in stdlib sqlite3.

Raw values are never written: each value is stored as HMAC-SHA256(salt, value), truncated to
16 bytes. The salt is random per store file; it only changes hash bytes, never a match result.
Known limit: whoever can read the file (mode 0600) gets the salt and can brute-force
low-entropy secrets such as short passwords offline; high-entropy secrets stay out of reach
because windows do not overlap (see herkoz.fingerprint).
"""

import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
from dataclasses import dataclass

from herkoz.fingerprint import Fingerprint, candidates, stored_windows
from herkoz.labeller import Label

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS taint (
    session_id TEXT NOT NULL, h BLOB NOT NULL, kind TEXT NOT NULL, trust TEXT NOT NULL,
    source TEXT NOT NULL, tool_use_id TEXT NOT NULL,
    PRIMARY KEY (session_id, h, tool_use_id)
);
"""
CHUNK = 500  # stays under SQLite's bound-parameter limit


@dataclass(frozen=True)
class Hit:
    kind: str
    trust: str
    source: str
    tool_use_id: str


class TaintStore:
    def __init__(self, path: str):
        if path != ":memory:":
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))  # salt + hashes: owner only
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        row = self.db.execute("SELECT v FROM meta WHERE k = 'salt'").fetchone()
        if row is None:
            self.db.execute("INSERT INTO meta VALUES ('salt', ?)", (secrets.token_bytes(32),))
            self.db.commit()
            row = self.db.execute("SELECT v FROM meta WHERE k = 'salt'").fetchone()
        self.salt = row[0]
        self.lock = threading.Lock()  # daemon handler threads share one connection

    def _h(self, value: str) -> bytes:
        return hmac.new(self.salt, value.encode(), hashlib.sha256).digest()[:16]

    def record(
        self, session_id: str, tool_use_id: str, label: Label, fps: set[Fingerprint]
    ) -> None:
        rows = []
        for fp in fps:
            values = {fp.value} | (stored_windows(fp.value) if fp.kind == "secret" else set())
            rows += [
                (session_id, self._h(v), fp.kind, label.trust, label.source, tool_use_id)
                for v in values
            ]
        with self.lock:
            self.db.executemany("INSERT OR IGNORE INTO taint VALUES (?, ?, ?, ?, ?, ?)", rows)
            self.db.commit()

    def hits(self, session_id: str, text: str) -> set[Hit]:
        """Stored fingerprints of this session that appear in `text` (whole or by shingle)."""
        hashes = [self._h(c) for c in candidates(text)]
        out = set()
        for i in range(0, len(hashes), CHUNK):
            part = hashes[i : i + CHUNK]
            q = (
                "SELECT DISTINCT kind, trust, source, tool_use_id FROM taint "
                f"WHERE session_id = ? AND h IN ({','.join('?' * len(part))})"
            )
            with self.lock:
                out |= {Hit(*r) for r in self.db.execute(q, (session_id, *part))}
        return out

    def close(self) -> None:
        self.db.close()
