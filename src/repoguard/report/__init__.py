"""Reporters. Each takes a ScanResult and returns or prints a rendering.

Shared rule: reporters only ever see ``Finding`` objects, which hold the
redacted value and fingerprint, never the raw secret. So no output format
can leak a credential, by construction.
"""

from __future__ import annotations

from repoguard.models import Finding, Severity


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Deterministic order: most severe first, then file, line, rule."""
    return sorted(
        findings,
        key=lambda f: (
            -f.severity.rank,
            f.kind,
            f.file,
            f.line,
            f.column,
            f.rule_id,
            f.commit or "",
        ),
    )


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {s.value: 0 for s in reversed(list(Severity))}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


def failing(findings: list[Finding], threshold: Severity) -> list[Finding]:
    return [f for f in findings if f.severity >= threshold]
