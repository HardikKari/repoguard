"""Machine-readable JSON report.

Stable top-level shape (``schema_version`` is bumped on breaking changes)::

    {
      "schema_version": 1,
      "tool": {"name": "repoguard", "version": "0.1.0"},
      "summary": {"total": 3, "by_severity": {...}, "fail_on": "high",
                  "failed": true, "files_scanned": 12, ...},
      "notes": [...],
      "findings": [ {rule_id, severity, file, line, column, redacted,
                     fingerprint, kind, source, commit, ...}, ... ]
    }
"""

from __future__ import annotations

import json
from typing import Any

from repoguard import __version__
from repoguard.models import Severity
from repoguard.report import count_by_severity, failing, sort_findings


def build(result, fail_on: Severity) -> dict[str, Any]:
    findings = sort_findings(result.findings)
    hs = result.history_stats
    return {
        "schema_version": 1,
        "tool": {"name": "repoguard", "version": __version__},
        "summary": {
            "total": len(findings),
            "by_severity": count_by_severity(findings),
            "fail_on": fail_on.value,
            "failed": bool(failing(findings, fail_on)),
            "files_scanned": result.files_scanned,
            "commits_scanned": hs.commits if hs is not None else None,
            "dependencies": result.dependencies,
            "manifests": sorted(result.manifests),
            "suppressed": result.suppressed,
        },
        "notes": list(result.notes),
        "findings": [f.to_dict() for f in findings],
    }


def dumps(result, fail_on: Severity) -> str:
    return json.dumps(build(result, fail_on), indent=2, sort_keys=False) + "\n"
