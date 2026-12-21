"""Orchestrates a scan: config -> working tree -> history -> de-duplication.

De-duplication rule: a secret that is still in the working tree is also in
the commit that introduced it. We report it once, at its current location,
and attach the commit that introduced it as ``extra["introduced_in"]``. A
secret that only exists in history is reported once, at the oldest commit
that added it (that is where it leaked first).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from repoguard.config import Config
from repoguard.models import Finding
from repoguard.secrets.engine import SecretEngine
from repoguard.secrets.files import SkipStats, is_git_repo, iter_text_files
from repoguard.secrets.git_history import HistoryStats, scan_history


@dataclass
class ScanOptions:
    history: bool = True
    since: str | None = None
    max_commits: int | None = None
    max_file_size: int = 1_000_000


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    file_stats: SkipStats = field(default_factory=SkipStats)
    history_stats: HistoryStats | None = None
    suppressed: int = 0
    notes: list[str] = field(default_factory=list)


def dedupe(working: list[Finding], history: list[Finding]) -> list[Finding]:
    current = {f.fingerprint: f for f in working}
    oldest: dict[str, Finding] = {}
    for f in history:  # git log is newest-first, so the last one seen is the oldest
        oldest[f.fingerprint] = f
    out = list(working)
    for fp, f in oldest.items():
        if fp in current:
            current[fp].extra["introduced_in"] = f.commit
        else:
            out.append(f)
    return out


def scan_secrets(root: str | Path, config: Config, options: ScanOptions) -> ScanResult:
    root = Path(root)
    allow = config.allowlist
    engine = SecretEngine(allow=allow)
    result = ScanResult()

    working: list[Finding] = []
    for rel, text in iter_text_files(
        root, max_bytes=options.max_file_size, stats=result.file_stats
    ):
        if allow.ignores_path(rel):
            continue  # skip early instead of scanning and suppressing
        result.files_scanned += 1
        working.extend(engine.scan_text(text, rel))

    history: list[Finding] = []
    if options.history or options.since:
        if root.is_dir() and is_git_repo(root):
            result.history_stats = HistoryStats()
            history = scan_history(
                root,
                engine,
                since=options.since,
                max_commits=options.max_commits,
                max_bytes=options.max_file_size,
                path_ignored=allow.ignores_path,
                stats=result.history_stats,
            )
        else:
            result.notes.append("history scan skipped: target is not a git repository")

    result.findings = dedupe(working, history)
    result.suppressed = allow.suppressed
    return result
