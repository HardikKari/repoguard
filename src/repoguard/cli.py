"""Command-line interface.

Milestone 1 ships a minimal ``scan`` (working tree, console table), plus
``rules`` and ``version``. History, dependencies, output formats and
``--fail-on`` arrive in later milestones.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from repoguard import __version__
from repoguard.models import Finding
from repoguard.secrets.engine import SecretEngine, load_rules
from repoguard.secrets.files import DEFAULT_MAX_BYTES, SkipStats, iter_text_files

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


def scan_working_tree(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> list[Finding]:
    engine = SecretEngine()
    findings: list[Finding] = []
    stats = SkipStats()
    for rel, text in iter_text_files(path, max_bytes=max_bytes, stats=stats):
        findings.extend(engine.scan_text(text, rel))
    return findings


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(exists=True, help="File or directory to scan.")] = Path(
        "."
    ),
    max_file_size: Annotated[
        int, typer.Option(help="Skip files larger than this many bytes.")
    ] = DEFAULT_MAX_BYTES,
) -> None:
    """Scan PATH for hardcoded secrets."""
    try:
        findings = scan_working_tree(path, max_file_size)
    except Exception as exc:  # noqa: BLE001 - any failure is a tool error (exit 2)
        err_console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(2) from exc
    table = Table(title=f"RepoGuard: {len(findings)} finding(s)")
    for col in ("Severity", "Rule", "Location", "Match"):
        table.add_column(col)
    for f in sorted(findings, key=lambda f: (-f.severity.rank, f.file, f.line)):
        table.add_row(f.severity.value, f.rule_id, f"{f.file}:{f.line}:{f.column}", f.redacted)
    console.print(table)
    raise typer.Exit(1 if findings else 0)
