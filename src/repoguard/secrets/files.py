"""Walk the working tree and yield scannable text files.

Skips, in order:
* files git ignores (when the target is a git repo we ask git itself with
  ``git ls-files --cached --others --exclude-standard``, so .gitignore,
  .git/info/exclude and global excludes all behave exactly like git),
* well-known vendor/build directories when the target is not a git repo,
* files larger than ``max_bytes`` (default 1 MB): minified bundles and data
  dumps are slow to scan and rarely contain hand-written secrets,
* binary files, detected by a NUL byte in the first 8 KB (the same heuristic
  git and grep use).
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from repoguard.gitutil import GitError, run_git

DEFAULT_MAX_BYTES = 1_000_000
BINARY_SNIFF_BYTES = 8192
SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)


@dataclass
class SkipStats:
    binary: int = 0
    too_large: int = 0
    unreadable: int = 0


def is_binary(chunk: bytes) -> bool:
    return b"\x00" in chunk


def is_git_repo(root: Path) -> bool:
    try:
        out = run_git(root, "rev-parse", "--is-inside-work-tree", timeout=30, check=False)
    except (OSError, GitError):
        return False
    return out.returncode == 0 and out.stdout.strip() == b"true"


def _git_files(root: Path) -> list[str]:
    out = run_git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard", timeout=120)
    return sorted({p for p in out.stdout.decode("utf-8", "replace").split("\0") if p})


def _walk_files(root: Path) -> list[str]:
    result: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            full = Path(dirpath, name)
            result.append(full.relative_to(root).as_posix())
    return result


def list_files(root: str | Path) -> list[str]:
    """Relative POSIX paths of candidate files under ``root``."""
    root = Path(root)
    if root.is_file():
        return [root.name]
    if is_git_repo(root):
        return _git_files(root)
    return _walk_files(root)


def iter_text_files(
    root: str | Path,
    max_bytes: int = DEFAULT_MAX_BYTES,
    stats: SkipStats | None = None,
) -> Iterator[tuple[str, str]]:
    """Yield ``(relative_path, text)`` for every scannable file."""
    root = Path(root)
    base = root.parent if root.is_file() else root
    stats = stats if stats is not None else SkipStats()
    for rel in list_files(root):
        full = base / rel
        try:
            if not full.is_file() or full.is_symlink():
                continue
            if full.stat().st_size > max_bytes:
                stats.too_large += 1
                continue
            data = full.read_bytes()
        except OSError:
            stats.unreadable += 1
            continue
        if is_binary(data[:BINARY_SNIFF_BYTES]):
            stats.binary += 1
            continue
        yield rel, data.decode("utf-8", errors="replace")
