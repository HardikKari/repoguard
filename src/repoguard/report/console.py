"""Human-readable console report (rich table + summary)."""

from __future__ import annotations

from typing import TextIO

from rich.console import Console
from rich.table import Table

from repoguard.models import Severity
from repoguard.report import count_by_severity, failing, sort_findings

STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def render(result, fail_on: Severity, console: Console) -> None:
    findings = sort_findings(result.findings)
    table = Table(title=f"RepoGuard: {len(findings)} finding(s)", title_justify="left")
    for col in ("Severity", "Type", "Rule", "Location", "Commit", "Match / Package"):
        table.add_column(col, overflow="fold")
    for f in findings:
        commit = (f.commit or "")[:10]
        if not commit and f.extra.get("introduced_in"):
            commit = f"(since {f.extra['introduced_in'][:7]})"
        match = f.redacted
        if f.extra.get("fixed_versions"):
            match += f" -> {', '.join(f.extra['fixed_versions'])}"
        table.add_row(
            f"[{STYLE[f.severity]}]{f.severity.value}[/]",
            f.kind,
            f.rule_id,
            f"{f.file}:{f.line}:{f.column}",
            commit,
            match,
        )
    if findings:
        console.print(table)
    else:
        console.print("[green]RepoGuard: no findings[/green]")

    counts = ", ".join(f"{n} {sev}" for sev, n in count_by_severity(findings).items() if n)
    parts = [f"{result.files_scanned} file(s)"]
    if result.history_stats is not None:
        parts.append(f"{result.history_stats.commits} commit(s)")
    if result.manifests:
        parts.append(f"{result.dependencies} dependencies in {len(result.manifests)} manifest(s)")
    if result.suppressed:
        parts.append(f"{result.suppressed} allowlisted")
    console.print(f"Scanned {', '.join(parts)}." + (f" Findings: {counts}." if counts else ""))
    for note in result.notes:
        console.print(f"[yellow]note:[/yellow] {note}")
    bad = failing(findings, fail_on)
    if bad:
        console.print(
            f"[bold red]FAIL[/bold red]: {len(bad)} finding(s) at or above '{fail_on.value}'"
        )
    else:
        console.print(f"[green]PASS[/green]: nothing at or above '{fail_on.value}'")


def write(result, fail_on: Severity, stream: TextIO) -> None:
    """Plain-text rendering for --output files (no colour codes)."""
    render(result, fail_on, Console(file=stream, no_color=True, width=160, soft_wrap=False))
