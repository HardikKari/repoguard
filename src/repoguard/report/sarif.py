"""SARIF 2.1.0 report, the format GitHub code scanning ingests.

Mapping decisions:
* One ``run`` with ``tool.driver.rules``: every built-in secret rule, plus one
  rule per dependency advisory found and ``unpinned-dependency`` if used.
  Results reference their rule by ``ruleId`` and ``ruleIndex``.
* ``level``: critical/high -> ``error``, medium -> ``warning``,
  low/info -> ``note``. SARIF levels are coarse, so the precise rating also
  goes into ``properties.security-severity`` (a CVSS-like number that GitHub
  uses to show Critical/High/Medium/Low in the Security tab).
* ``partialFingerprints["repoguard/v1"]`` carries our SHA-256 fingerprint.
  GitHub uses partial fingerprints to recognise the same alert across runs,
  so a finding is not re-opened as "new" every time the file shifts.
* Locations are repo-relative URIs with ``uriBaseId: %SRCROOT%`` and
  percent-encoding (spaces etc.). Columns are Python string offsets, so the
  run declares ``columnKind: unicodeCodePoints``.
* Dependency findings point at the manifest line that pins the package.
* History findings point at the file/line *in the commit that added the
  secret*; the commit and author date are in ``properties``.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from repoguard import PROJECT_URL, __version__
from repoguard.models import Finding, Severity
from repoguard.report import sort_findings
from repoguard.secrets.engine import Rule, load_rules

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "2.0",
    Severity.INFO: "0.0",
}

REMEDIATION = (
    "A hardcoded credential was found. Treat it as compromised: **revoke/rotate it "
    "first**, then remove it from the code (use environment variables or a secrets "
    "manager). Deleting the line is not enough if it was committed: it stays in git "
    "history until the history is rewritten. If this is a test value, allowlist it in "
    "`.repoguard.toml` or add a `repoguard:ignore` comment."
)


def _secret_rule(rule: Rule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "name": "".join(w.capitalize() for w in rule.id.split("-")),
        "shortDescription": {"text": rule.name},
        "fullDescription": {"text": rule.description},
        "help": {
            "text": f"{rule.description}\n\n{REMEDIATION}",
            "markdown": f"{rule.description}\n\n{REMEDIATION}",
        },
        "defaultConfiguration": {"level": LEVEL[rule.severity]},
        "properties": {
            "tags": ["security", "secret"],
            "security-severity": SECURITY_SEVERITY[rule.severity],
            "precision": "high" if not rule.generic else "medium",
        },
    }


def _dependency_rule(f: Finding) -> dict[str, Any]:
    if f.rule_id == "unpinned-dependency":
        text = (
            "A dependency is not pinned to an exact version, so it cannot be checked "
            "against vulnerability databases and installs are not reproducible."
        )
        return {
            "id": f.rule_id,
            "name": "UnpinnedDependency",
            "shortDescription": {"text": "Unpinned dependency"},
            "fullDescription": {"text": text},
            "help": {"text": text + " Pin it with == or use a lockfile."},
            "defaultConfiguration": {"level": "note"},
            "properties": {
                "tags": ["dependency", "supply-chain"],
                "security-severity": SECURITY_SEVERITY[Severity.INFO],
            },
        }
    ex = f.extra
    fixed = ", ".join(ex.get("fixed_versions") or []) or "no fixed version published yet"
    aliases = ", ".join(ex.get("aliases") or [])
    text = f"{f.rule_name}" + (f" ({aliases})" if aliases else "")
    help_text = (
        f"{text}\n\nAffected package: {ex.get('package')} ({ex.get('ecosystem')}). "
        f"Fixed in: {fixed}. Details: {ex.get('url')}"
    )
    return {
        "id": f.rule_id,
        "name": f.rule_id.replace("-", ""),
        "shortDescription": {"text": f.rule_name[:1000] or f.rule_id},
        "fullDescription": {"text": text[:1000]},
        "helpUri": ex.get("url"),
        "help": {"text": help_text, "markdown": help_text},
        "defaultConfiguration": {"level": LEVEL[f.severity]},
        "properties": {
            "tags": ["security", "dependency", "vulnerability"],
            "security-severity": SECURITY_SEVERITY[f.severity],
        },
    }


def _result(f: Finding, rule_index: int) -> dict[str, Any]:
    msg = f.message or f.rule_name
    if f.kind == "secret":
        msg = f"{f.rule_name}: {f.redacted}"
        if f.commit:
            msg += (
                f" (in git history: added in commit {f.commit[:12]}"
                f" on {f.author_date}; rotate it even though it may be deleted now)"
            )
    props: dict[str, Any] = {
        "kind": f.kind,
        "source": f.source,
        "repoguardSeverity": f.severity.value,
    }
    if f.commit:
        props.update(commit=f.commit, authorDate=f.author_date)
    for key in ("introduced_in", "package", "version", "ecosystem", "fixed_versions", "aliases"):
        if key in f.extra:
            props[key] = f.extra[key]
    return {
        "ruleId": f.rule_id,
        "ruleIndex": rule_index,
        "level": LEVEL[f.severity],
        "message": {"text": msg},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(f.file), "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": max(f.line, 1), "startColumn": max(f.column, 1)},
                }
            }
        ],
        "partialFingerprints": {"repoguard/v1": f.fingerprint},
        "properties": props,
    }


def build(result, rules: list[Rule] | None = None) -> dict[str, Any]:
    findings = sort_findings(result.findings)
    sarif_rules = [_secret_rule(r) for r in (rules if rules is not None else load_rules())]
    index = {r["id"]: i for i, r in enumerate(sarif_rules)}
    for f in findings:
        if f.rule_id not in index:
            index[f.rule_id] = len(sarif_rules)
            sarif_rules.append(_dependency_rule(f))
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "RepoGuard",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": PROJECT_URL,
                        "rules": sarif_rules,
                    }
                },
                "columnKind": "unicodeCodePoints",
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {"level": "note", "message": {"text": n}} for n in result.notes
                        ],
                    }
                ],
                "results": [_result(f, index[f.rule_id]) for f in findings],
            }
        ],
    }


def dumps(result) -> str:
    return json.dumps(build(result), indent=2) + "\n"
