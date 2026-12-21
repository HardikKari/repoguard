"""Command-line interface.

Commands: ``scan``, ``rules``, ``version``.

Exit codes of ``scan`` (the contract CI relies on):
  0  no finding at or above ``--fail-on``
  1  at least one finding at or above ``--fail-on``
  2  tool error (bad config, git or OSV failure, unexpected crash)

Exit code 2 is deliberately distinct from 1: a scanner that crashes must
never look like "found something" or, worse, like a clean pass. Any
unexpected exception is caught and mapped to 2, because Python's default
for an uncaught exception is exit status 1, which a CI gate would misread
as "findings".
"""

from __future__ import annotations

import sys
from enum import StrEnum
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
from repoguard.report import console as console_report
from repoguard.report import failing, json_out, sarif
from repoguard.scanner import ScanOptions, run_scan
from repoguard.secrets.engine import load_rules

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="RepoGuard: find hardcoded secrets and vulnerable dependencies.",
)
console = Console()
err_console = Console(stderr=True)


class OutputFormat(StrEnum):
    console = "console"
    json = "json"
    sarif = "sarif"


class FailOn(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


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
    fmt: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Report format.")
    ] = OutputFormat.console,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report to FILE.")
    ] = None,
    sarif_out: Annotated[
        Path | None,
        typer.Option(
            "--sarif",
            help="Also write a SARIF report to FILE (e.g. for GitHub code scanning), "
            "whatever --format is.",
        ),
    ] = None,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(
            help="Exit 1 if any finding is at or above this severity "
            "(default: medium, or [scan] fail_on)."
        ),
    ] = None,
    history: Annotated[
        bool | None,
        typer.Option("--history/--no-history", help="Also scan git history (default: on)."),
    ] = None,
    since: Annotated[
        str | None,
        typer.Option(help="Only scan history after this commit/ref (ref..HEAD) or date."),
    ] = None,
    all_branches: Annotated[
        bool,
        typer.Option(
            "--all-branches/--head-only",
            help="History: walk every branch and tag (default), or only commits reachable "
            "from HEAD (use in CI checks of a single branch).",
        ),
    ] = True,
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
        threshold = Severity(fail_on.value) if fail_on else cfg.fail_on
        options = ScanOptions(
            history=cfg.history if history is None else history,
            since=since,
            max_commits=max_commits or cfg.max_commits,
            all_branches=all_branches,
            max_file_size=max_file_size or cfg.max_file_size,
            secrets=secrets,
            deps=cfg.deps if deps is None else deps,
            use_cache=not no_cache,
        )
        result = run_scan(path, cfg, options)
        _emit(result, fmt, output, threshold)
        if sarif_out is not None:
            sarif_out.write_text(sarif.dumps(result), encoding="utf-8")
            err_console.print(f"SARIF report written to {sarif_out}")
    except (ConfigError, GitError, OSVError, OSError) as exc:
        err_console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(2) from exc
    except Exception as exc:  # noqa: BLE001 - crash must be exit 2, never 1
        err_console.print(f"[red]internal error:[/red] {type(exc).__name__}: {exc}")
        raise typer.Exit(2) from exc
    raise typer.Exit(1 if failing(result.findings, threshold) else 0)


def _emit(result, fmt: OutputFormat, output: Path | None, threshold: Severity) -> None:
    if fmt is OutputFormat.console:
        if output is None:
            console_report.render(result, threshold, console)
            return
        with output.open("w", encoding="utf-8") as fh:
            console_report.write(result, threshold, fh)
    else:
        text = (
            json_out.dumps(result, threshold) if fmt is OutputFormat.json else sarif.dumps(result)
        )
        if output is None:
            # machine formats go to stdout untouched, so `| jq` always works;
            # human summaries go to stderr
            sys.stdout.write(text)
            sys.stdout.flush()
        else:
            output.write_text(text, encoding="utf-8")
    bad = len(failing(result.findings, threshold))
    status = "[bold red]FAIL[/]" if bad else "[green]PASS[/]"
    where = f", report written to {output}" if output else ""
    err_console.print(
        f"RepoGuard: {len(result.findings)} finding(s), {bad} at or above "
        f"'{threshold.value}': {status}{where}"
    )
