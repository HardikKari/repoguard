"""Command-line interface.

``scan`` covers the working tree and git history (console table), plus
``rules`` and ``version``. Dependencies, output formats and ``--fail-on``
arrive in later milestones.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from repoguard import __version__
from repoguard.config import ConfigError, load_config
from repoguard.deps.osv import OSVError
from repoguard.gitutil import GitError
from repoguard.models import Severity
from repoguard.scanner import ScanOptions, run_scan
from repoguard.secrets.engine import load_rules

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="RepoGuard: find hardcoded secrets and vulnerable dependencies.",
)
console = Console()
err_console = Console(stderr=True)


@app.command()
def version() -> None:
    """Print the RepoGuard version."""
    console.print(f"repoguard {__version__}")


@app.command()
def rules() -> None:
    """List the built-in secret detection rules."""
    table = Table(title="RepoGuard rules")
    for col in ("ID", "Name", "Severity", "Keywords", "Entropy"):
        table.add_column(col)
    for r in load_rules():
        table.add_row(
            r.id,
            r.name,
            r.severity.value,
            ", ".join(r.keywords),
            "" if r.entropy_min is None else f">= {r.entropy_min}",
        )
    console.print(table)


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(exists=True, help="File or directory to scan.")] = Path(
        "."
    ),
    history: Annotated[
        bool | None,
        typer.Option("--history/--no-history", help="Also scan git history (default: on)."),
    ] = None,
    since: Annotated[
        str | None,
        typer.Option(help="Only scan history after this commit/ref (ref..HEAD) or date."),
    ] = None,
    max_commits: Annotated[
        int | None, typer.Option(min=1, help="Scan at most N commits of history.")
    ] = None,
    max_file_size: Annotated[
        int | None, typer.Option(min=1, help="Skip files larger than this many bytes.")
    ] = None,
    deps: Annotated[
        bool | None,
        typer.Option("--deps/--no-deps", help="Check lockfiles against OSV.dev (default: on)."),
    ] = None,
    secrets: Annotated[
        bool, typer.Option("--secrets/--no-secrets", help="Scan for hardcoded secrets.")
    ] = True,
    no_cache: Annotated[
        bool, typer.Option("--no-cache", help="Ignore the 24h OSV response cache.")
    ] = False,
    config: Annotated[
        Path | None, typer.Option(help="Config file (default: PATH/.repoguard.toml).")
    ] = None,
) -> None:
    """Scan PATH for hardcoded secrets (working tree + git history) and vulnerable
    dependencies (OSV.dev)."""
    try:
        cfg = load_config(path, config)
        # precedence: command-line flag > config file > built-in default
        options = ScanOptions(
            history=cfg.history if history is None else history,
            since=since,
            max_commits=max_commits or cfg.max_commits,
            max_file_size=max_file_size or cfg.max_file_size,
            secrets=secrets,
            deps=cfg.deps if deps is None else deps,
            use_cache=not no_cache,
        )
        result = run_scan(path, cfg, options)
    except (ConfigError, GitError, OSVError, OSError) as exc:
        err_console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(2) from exc
    findings = result.findings
    table = Table(title=f"RepoGuard: {len(findings)} finding(s)")
    for col in ("Severity", "Rule", "Location", "Commit", "Match"):
        table.add_column(col)
    for f in sorted(findings, key=lambda f: (-f.severity.rank, f.file, f.line)):
        table.add_row(
            f.severity.value,
            f.rule_id,
            f"{f.file}:{f.line}:{f.column}",
            (f.commit or "")[:10],
            f.redacted,
        )
    console.print(table)
    hs = result.history_stats
    summary = f"{result.files_scanned} file(s) scanned"
    if hs is not None:
        summary += f", {hs.commits} commit(s) of history"
    if result.manifests:
        summary += f", {result.dependencies} dependencies in {len(result.manifests)} manifest(s)"
    if result.suppressed:
        summary += f", {result.suppressed} match(es) allowlisted"
    err_console.print(summary)
    for note in result.notes:
        err_console.print(f"[yellow]note:[/yellow] {note}")
    # Interim gate until --fail-on (Milestone 4): anything above info fails.
    raise typer.Exit(1 if any(f.severity > Severity.INFO for f in findings) else 0)
