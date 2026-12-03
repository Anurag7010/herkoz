"""Taint store: per-session salted hashes of fingerprints in stdlib sqlite3.

Raw values are never written: each value is stored as HMAC-SHA256(salt, value), truncated to
16 bytes. The salt lives in `<db>.key`, so the database alone cannot be used to guess values.
A missing or wrong key raises: carrying on with a new one would silently match nothing.
Known limit: whoever reads BOTH files (mode 0600) can rebuild stored secrets offline, because
rolling windows overlap (see herkoz.fingerprint).
"""

import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
from dataclasses import dataclass

from herkoz.fingerprint import Fingerprint, candidates, shingles
from herkoz.labeller import Label

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS taint (
    session_id TEXT NOT NULL, h BLOB NOT NULL, kind TEXT NOT NULL, trust TEXT NOT NULL,
    source TEXT NOT NULL, tool_use_id TEXT NOT NULL,
    PRIMARY KEY (session_id, h, tool_use_id)
);
CREATE TABLE IF NOT EXISTS denied (
    session_id TEXT NOT NULL, h BLOB NOT NULL, PRIMARY KEY (session_id, h)
);
CREATE TABLE IF NOT EXISTS degraded (session_id TEXT PRIMARY KEY);
"""
CHUNK = 500  # stays under SQLite's bound-parameter limit


@dataclass(frozen=True)
class Hit:
    kind: str
    trust: str
    source: str
    tool_use_id: str


class KeyFileError(RuntimeError):
    """The salt file is missing, malformed or belongs to another database."""


def _open_private(path: str, flags: int) -> int:
    fd = os.open(path, flags | os.O_NOFOLLOW, 0o600)
    os.fchmod(fd, 0o600)  # the file may already exist with looser permissions
    return fd


def _create_key(path: str) -> None:
    """Write a temp file and link it into place, so no reader ever sees a partial key."""
    tmp = f"{path}.{secrets.token_hex(8)}"
    try:
        with os.fdopen(_open_private(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY), "wb") as f:
            f.write(secrets.token_bytes(32))
            f.flush()
            os.fsync(f.fileno())
        os.link(tmp, path)
    except FileExistsError:
        pass  # another process created it first; use theirs
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _load_salt(path: str, create: bool) -> bytes:
    if create:
        _create_key(path)
    try:
        with os.fdopen(_open_private(path, os.O_RDONLY), "rb") as f:
            salt = f.read()
    except FileNotFoundError:
        raise KeyFileError(f"missing key file {path}") from None
    if len(salt) != 32:
        raise KeyFileError(f"malformed key file {path}")
    return salt


class TaintStore:
    def __init__(self, path: str):
        if path != ":memory:":
            os.close(_open_private(path, os.O_CREAT | os.O_RDWR))
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        try:
            self._bind_key(path)
        except Exception:
            self.db.close()
            raise
        self.lock = threading.Lock()  # daemon handler threads share one connection

    def _bind_key(self, path: str) -> None:
        row = self.db.execute("SELECT v FROM meta WHERE k = 'key_check'").fetchone()
        has_rows = (
            self.db.execute("SELECT 1 FROM taint UNION ALL SELECT 1 FROM denied LIMIT 1").fetchone()
            is not None
        )
        if row is None and has_rows:
            raise KeyFileError("database has hashed rows but no key check")
        self.salt = (
            secrets.token_bytes(32)
            if path == ":memory:"
            else _load_salt(path + ".key", create=row is None)
        )
        check = self._h("herkoz key check")
        if row is None:
            self.db.execute("INSERT OR IGNORE INTO meta VALUES ('key_check', ?)", (check,))
            self.db.commit()
            row = self.db.execute("SELECT v FROM meta WHERE k = 'key_check'").fetchone()
        if not hmac.compare_digest(row[0], check):
            raise KeyFileError("key file does not belong to this database")

    def _h(self, value: str) -> bytes:
        data = value.encode("utf-8", "surrogatepass")
        return hmac.new(self.salt, data, hashlib.sha256).digest()[:16]

    def record(
        self, session_id: str, tool_use_id: str, label: Label, fps: set[Fingerprint]
    ) -> None:
        rows = []
        for fp in fps:
            values = {fp.value} | (shingles(fp.value) if fp.kind == "secret" else set())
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

    def deny(self, session_id: str, resources: frozenset[str]) -> None:
        """Remember the resources (see herkoz.sinks) of a denied call, hashed."""
        rows = [(session_id, self._h("denied\0" + r)) for r in resources]
        with self.lock:
            self.db.executemany("INSERT OR IGNORE INTO denied VALUES (?, ?)", rows)
            self.db.commit()

    def is_denied(self, session_id: str, resources: frozenset[str]) -> bool:
        with self.lock:
            q = "SELECT h FROM denied WHERE session_id = ?"
            stored = {r[0] for r in self.db.execute(q, (session_id,))}
        return bool(stored) and any(self._h("denied\0" + r) in stored for r in resources)

    def mark_degraded(self, session_id: str) -> None:
        """Tracking is incomplete for this session, so its sink calls cannot be vouched for."""
        with self.lock:
            self.db.execute("INSERT OR IGNORE INTO degraded VALUES (?)", (session_id,))
            self.db.commit()

    def is_degraded(self, session_id: str) -> bool:
        with self.lock:
            q = "SELECT 1 FROM degraded WHERE session_id = ?"
            return self.db.execute(q, (session_id,)).fetchone() is not None

    def close(self) -> None:
        self.db.close()
