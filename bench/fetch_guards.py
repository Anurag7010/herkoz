"""Fetch every guard listed in bench/guards/guards.toml at its pinned commit SHA.

Checkouts go to bench/guards/cache/<name>/ (git-ignored). Third-party code is never committed.
Uses `git fetch --depth 1 origin <sha>`, so the checkout is exactly the pinned commit.
Guards with `fetch = false` (e.g. need a compiler) are not downloaded.
"""

import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).parent
GUARDS_TOML = ROOT / "guards" / "guards.toml"
CACHE = ROOT / "guards" / "cache"


def load_guards(path: Path = GUARDS_TOML) -> list[dict]:
    with path.open("rb") as f:
        return tomllib.load(f)["guard"]


def fetch(guard: dict) -> Path:
    dest = CACHE / guard["name"]
    sha = guard["sha"]
    head = dest / ".git" / "HEAD"
    if head.exists():
        cur = subprocess.run(
            ["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True
        ).stdout.strip()
        if cur == sha:
            return dest
    dest.mkdir(parents=True, exist_ok=True)
    url = f"https://github.com/{guard['repo']}.git"
    git = ["git", "-C", str(dest), "-c", "advice.detachedHead=false"]
    for cmd in (
        ["git", "-C", str(dest), "init", "-q"],
        [*git, "fetch", "-q", "--depth", "1", url, sha],
        [*git, "checkout", "-q", "FETCH_HEAD"],
    ):
        subprocess.run(cmd, check=True)
    got = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    if got != sha:
        sys.exit(f"{guard['name']}: checked out {got}, expected {sha}")
    return dest


def main() -> None:
    for g in load_guards():
        if not g.get("fetch", True):
            print(f"skip fetch {g['name']}: {g.get('skip_reason', '')}")
            continue
        print(f"{g['name']}: {fetch(g)} @ {g['sha'][:12]}")


if __name__ == "__main__":
    main()
