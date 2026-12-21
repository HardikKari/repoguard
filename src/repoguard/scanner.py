"""Orchestrates a scan: secrets (working tree -> history -> dedup) and dependencies.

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
from repoguard.deps.osv import OSVClient, OSVStats
from repoguard.deps.parsers import Dependency, ParseError, parser_for
from repoguard.models import Finding, Severity, fingerprint
from repoguard.secrets.engine import SecretEngine
from repoguard.secrets.files import SkipStats, is_git_repo, iter_text_files, list_files
from repoguard.secrets.git_history import HistoryStats, scan_history

# Lockfiles are routinely several MB, so they get their own, larger limit.
MAX_MANIFEST_BYTES = 50_000_000


@dataclass
class ScanOptions:
    history: bool = True
    since: str | None = None
    max_commits: int | None = None
    all_branches: bool = True
    max_file_size: int = 1_000_000
    secrets: bool = True
    deps: bool = True
    use_cache: bool = True


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    file_stats: SkipStats = field(default_factory=SkipStats)
    history_stats: HistoryStats | None = None
    suppressed: int = 0
    notes: list[str] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    dependencies: int = 0
    osv_stats: OSVStats | None = None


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
                all_branches=options.all_branches,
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


# --- dependencies ----------------------------------------------------------------


def _unpinned_finding(dep: Dependency) -> Finding:
    spec = dep.spec or "(no version)"
    return Finding(
        rule_id="unpinned-dependency",
        rule_name="Unpinned dependency",
        severity=Severity.INFO,
        file=dep.file,
        line=dep.line,
        column=1,
        redacted=f"{dep.name} {spec}",
        fingerprint=fingerprint("unpinned-dependency", dep.file, dep.name),
        kind="dependency",
        message=(
            f"{dep.name} is not pinned to an exact version ({spec}); it cannot be "
            "checked against OSV and installs are not reproducible"
        ),
        extra={"package": dep.name, "ecosystem": dep.ecosystem, "spec": dep.spec},
    )


def scan_dependencies(
    root: str | Path,
    config: Config,
    result: ScanResult,
    client: OSVClient,
) -> list[Finding]:
    root = Path(root)
    base = root.parent if root.is_file() else root
    allow = config.allowlist
    deps: list[Dependency] = []
    for rel in list_files(root):
        parse = parser_for(rel)
        if parse is None or allow.ignores_path(rel):
            continue
        full = base / rel
        try:
            if full.stat().st_size > MAX_MANIFEST_BYTES:
                result.notes.append(f"{rel}: skipped, larger than {MAX_MANIFEST_BYTES} bytes")
                continue
            parsed = parse(full.read_text("utf-8", errors="replace"), rel)
        except (OSError, ParseError) as exc:
            result.notes.append(f"{rel}: could not parse ({exc})")
            continue
        result.manifests.append(rel)
        result.notes.extend(parsed.notes)
        deps.extend(parsed.dependencies)
    result.dependencies = len(deps)

    findings = [_unpinned_finding(d) for d in deps if not d.pinned]
    pinned = [d for d in deps if d.pinned]
    if not pinned:
        return findings
    matches = client.check((d.ecosystem, d.name, d.version) for d in pinned)  # type: ignore[misc]
    result.osv_stats = client.stats
    seen: set[str] = set()
    for d in pinned:
        for vm in matches.get((d.ecosystem, d.name, d.version), []):  # type: ignore[arg-type]
            fp = fingerprint(vm.vuln_id, d.file, f"{d.ecosystem}:{d.name}@{d.version}")
            if fp in seen or allow.ignores_vuln(vm.vuln_id, vm.aliases, fp):
                continue
            seen.add(fp)
            fix = f" Fixed in: {', '.join(vm.fixed)}." if vm.fixed else " No fixed version yet."
            alias = f" ({', '.join(vm.aliases)})" if vm.aliases else ""
            findings.append(
                Finding(
                    rule_id=vm.vuln_id,
                    rule_name=vm.summary or vm.vuln_id,
                    severity=vm.severity,
                    file=d.file,
                    line=d.line,
                    column=1,
                    redacted=f"{d.name}@{d.version}",
                    fingerprint=fp,
                    kind="dependency",
                    message=f"{d.name} {d.version} is affected by {vm.vuln_id}{alias}.{fix}",
                    extra={
                        "package": d.name,
                        "version": d.version,
                        "ecosystem": d.ecosystem,
                        "fixed_versions": vm.fixed,
                        "aliases": vm.aliases,
                        "severity_source": vm.severity_source,
                        "url": vm.url,
                        "dev": d.dev,
                    },
                )
            )
    return findings


def run_scan(
    root: str | Path,
    config: Config,
    options: ScanOptions,
    client: OSVClient | None = None,
) -> ScanResult:
    """Full scan: secrets and/or dependencies, according to ``options``."""
    result = scan_secrets(root, config, options) if options.secrets else ScanResult()
    if options.deps:
        client = client or OSVClient(use_cache=options.use_cache)
        result.findings += scan_dependencies(root, config, result, client)
    result.suppressed = config.allowlist.suppressed
    return result
