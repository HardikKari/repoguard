"""Scan git history for secrets that were ever *added*, even if later deleted.

Deleting a secret in a new commit does not remove it: anyone who clones the
repo can still ``git show`` the old commit. So we walk every commit's patch:

    git log -p --all --no-color --unified=0 --format=<sentinel>%H %aI

``--unified=0`` drops context lines, so each hunk contains only the lines
that were removed (``-``) and added (``+``). We keep only added lines, since a
removed line was added by some earlier commit and is reported there.

Parsing is driven by hunk headers, not by looking at prefixes alone:
``@@ -12,2 +12,3 @@`` says exactly how many ``-`` and ``+`` lines follow, so an
added line whose content happens to start with ``++ b/`` (i.e. the raw diff
line ``+++ b/...``) is never mistaken for a file header. The new-file line
counter from the same header gives the real line number of each added line.

The added lines of one file in one commit are joined and handed to the same
engine used for the working tree, with a ``line_numbers`` map so the reported
line is the line in that commit's version of the file.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from repoguard.gitutil import check_not_option, run_git, stream_git
from repoguard.models import Finding
from repoguard.secrets.engine import SecretEngine

RECORD = "\x1e"  # ASCII record separator: cannot appear at the start of a diff line
LOG_FORMAT = "--format=%x1e%H %aI"
_HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class AddedBlock:
    commit: str
    author_date: str
    path: str
    lines: list[str] = field(default_factory=list)
    numbers: list[int] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


def unquote_path(raw: str) -> str:
    """Undo git's C-style quoting of unusual file names (``"b/a\\tb.txt"``)."""
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        inner = raw[1:-1]
        # \ooo octal escapes are UTF-8 bytes; decode escapes to latin-1 bytes first
        raw = (
            inner.encode("latin-1", "backslashreplace")
            .decode("unicode_escape")
            .encode("latin-1")
            .decode("utf-8", "replace")
        )
    return raw[2:] if raw.startswith("b/") else raw


def parse_log(lines: Iterable[str]) -> Iterator[AddedBlock]:
    """Parse ``git log -p --unified=0`` output into per-(commit, file) blocks."""
    commit = date = ""
    block: AddedBlock | None = None
    old_left = new_left = 0
    new_no = 0

    for line in lines:
        if old_left or new_left:  # inside a hunk: counts tell us what each line is
            if line.startswith("\\"):  # "\ No newline at end of file"
                continue
            if line.startswith("+") and new_left:
                if block is not None:
                    block.lines.append(line[1:])
                    block.numbers.append(new_no)
                new_no += 1
                new_left -= 1
                continue
            if line.startswith("-") and old_left:
                old_left -= 1
                continue
            old_left = new_left = 0  # malformed hunk: resync on headers

        if line.startswith(RECORD):
            if block and block.lines:
                yield block
            block = None
            commit, _, date = line[1:].partition(" ")
        elif line.startswith("diff --git "):
            if block and block.lines:
                yield block
            block = None
        elif line.startswith("+++ "):
            target = line[4:]
            path = unquote_path(target)
            block = None if target == "/dev/null" else AddedBlock(commit, date, path)
        elif m := _HUNK.match(line):
            old_left = int(m.group(2)) if m.group(2) is not None else 1
            new_left = int(m.group(4)) if m.group(4) is not None else 1
            new_no = int(m.group(3))
    if block and block.lines:
        yield block


def is_commit(root: str | Path, rev: str) -> bool:
    check_not_option(rev, "revision")
    proc = run_git(root, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}", check=False)
    return proc.returncode == 0


def build_log_args(
    root: str | Path,
    since: str | None,
    max_commits: int | None,
    all_branches: bool = True,
) -> list[str]:
    """Build the ``git log`` arguments.

    ``all_branches``: ``--all`` walks every ref (local branches, tags and, in a
    CI checkout with fetch-depth 0, every *remote* branch too). Good for an
    audit; wrong for a CI check of one branch, which would then fail because
    of secrets on someone else's unmerged branch. ``False`` walks only
    commits reachable from HEAD.
    """
    scope = "--all" if all_branches else "HEAD"
    args = [
        "-c",
        "core.quotePath=false",
        "log",
        "-p",
        "--no-color",
        "--unified=0",
        "--no-ext-diff",
        "--no-textconv",
        LOG_FORMAT,
    ]
    if since:
        check_not_option(since, "--since value")
        if is_commit(root, since):
            args.append(f"{since}..HEAD")  # CI: only commits not yet on the base branch
        else:
            args += [scope, f"--since={since}"]  # a date: "2024-01-01", "2 weeks ago"
    else:
        args.append(scope)
    if max_commits:
        args.append(f"--max-count={int(max_commits)}")
    args += ["--", "."]  # limit to the scanned directory when it is a subfolder
    return args


@dataclass
class HistoryStats:
    commits: int = 0
    blocks: int = 0
    skipped_paths: int = 0
    too_large: int = 0


def scan_history(
    root: str | Path,
    engine: SecretEngine,
    *,
    since: str | None = None,
    max_commits: int | None = None,
    all_branches: bool = True,
    max_bytes: int = 1_000_000,
    path_ignored=None,
    stats: HistoryStats | None = None,
    timeout: float = 1800,
) -> list[Finding]:
    """Return secret findings from added lines across history (newest commit first)."""
    stats = stats if stats is not None else HistoryStats()
    prefix = run_git(root, "rev-parse", "--show-prefix").stdout.decode().strip()
    args = build_log_args(root, since, max_commits, all_branches)

    def counted(lines: Iterable[str]) -> Iterator[str]:
        for line in lines:
            if line.startswith(RECORD):
                stats.commits += 1
            yield line

    findings: list[Finding] = []
    for block in parse_log(counted(stream_git(root, *args, timeout=timeout))):
        path = block.path
        if prefix:
            if not path.startswith(prefix):
                continue
            path = path[len(prefix) :]
        if path_ignored is not None and path_ignored(path):
            stats.skipped_paths += 1
            continue
        text = block.text
        if len(text) > max_bytes:
            stats.too_large += 1
            continue
        stats.blocks += 1
        findings.extend(
            engine.scan_text(
                text,
                path,
                line_numbers=block.numbers,
                commit=block.commit,
                author_date=block.author_date,
            )
        )
    return findings
