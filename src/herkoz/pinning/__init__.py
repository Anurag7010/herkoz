"""Manifest pinning (docs/design.md section 4): pin each MCP tool's definition when first listed.

A digest covers exactly `name`, `description` and `inputSchema`. A pin is never overwritten: a tool
whose listed definition differs, or that appears after the server's first complete listing, counts
as changed until the user runs `herkoz unpin <server>`. Pins are kept across sessions.
Only the proxy opens pins.db: the daemon never sees a tool listing.

Known limits: a definition that is hostile from the first listing is pinned as it is; `title`,
`outputSchema` and `annotations` are not covered. A deleted or emptied pins.db pins whatever is
listed next (trust on first use again).
"""

import hashlib
import json
import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS pins (
    server TEXT NOT NULL, tool TEXT NOT NULL, pinned TEXT NOT NULL, seen TEXT NOT NULL,
    PRIMARY KEY (server, tool)
);
CREATE TABLE IF NOT EXISTS listed (server TEXT PRIMARY KEY);
"""
FIELDS = ("name", "description", "inputSchema")


def digest(tool: dict) -> str:
    data = json.dumps({f: tool.get(f) for f in FIELDS}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()


class PinStore:
    def __init__(self, path: Path):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        self.lock = threading.Lock()

    def observe(self, server: str, tools: list[dict], last_page: bool = True) -> set[str]:
        """Record one page of a tools/list result; returns the names that count as changed.

        Every tool needs a string `name`. A name listed twice is changed if either copy differs.
        """
        found: dict[str, list[str]] = {}
        for tool in tools:
            found.setdefault(tool["name"], []).append(digest(tool))
        changed = set()
        with self.lock, self.db:
            known = self.db.execute("SELECT 1 FROM listed WHERE server = ?", (server,)).fetchone()
            for name, digests in found.items():
                # After the first listing a new tool gets an empty pin, which nothing matches.
                self.db.execute(
                    "INSERT OR IGNORE INTO pins VALUES (?, ?, ?, ?)",
                    (server, name, "" if known else digests[0], digests[0]),
                )
                # Read back: another process may have pinned first.
                pinned = self.db.execute(
                    "SELECT pinned FROM pins WHERE server = ? AND tool = ?", (server, name)
                ).fetchone()[0]
                seen = next((d for d in digests if d != pinned), pinned)
                self.db.execute(
                    "UPDATE pins SET seen = ? WHERE server = ? AND tool = ?", (seen, server, name)
                )
                if seen != pinned:
                    changed.add(name)
            if last_page:
                self.db.execute("INSERT OR IGNORE INTO listed VALUES (?)", (server,))
        return changed

    def listed(self, server: str) -> bool:
        """True once a listing of this server has reached its last page."""
        with self.lock:
            row = self.db.execute("SELECT 1 FROM listed WHERE server = ?", (server,)).fetchone()
        return row is not None

    def state(self, server: str, tool: str) -> bool | None:
        """True when changed, False when as pinned, None when never listed."""
        with self.lock:
            row = self.db.execute(
                "SELECT pinned != seen FROM pins WHERE server = ? AND tool = ?", (server, tool)
            ).fetchone()
        return None if row is None else bool(row[0])

    def reset(self, server: str) -> int:
        with self.lock, self.db:
            self.db.execute("DELETE FROM listed WHERE server = ?", (server,))
            return self.db.execute("DELETE FROM pins WHERE server = ?", (server,)).rowcount

    def close(self) -> None:
        self.db.close()
