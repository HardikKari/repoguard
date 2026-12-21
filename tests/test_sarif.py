"""SARIF output is validated against the official OASIS SARIF 2.1.0 schema
(vendored in tests/sarif-schema-2.1.0.json, see SARIF_SCHEMA_SOURCE.md)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fixtures.cases import AWS_DOC_KEY_ID
from jsonschema import Draft4Validator

from repoguard.config import Config
from repoguard.models import Finding, Severity, fingerprint, redact
from repoguard.report import sarif
from repoguard.scanner import ScanOptions, ScanResult, run_scan
from repoguard.secrets.engine import load_rules

SCHEMA = json.loads((Path(__file__).parent / "sarif-schema-2.1.0.json").read_text())
VALIDATOR = Draft4Validator(SCHEMA)


def validate(doc: dict) -> None:
    errors = sorted(VALIDATOR.iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors[:10])


def secret_finding(**kw) -> Finding:
    base = dict(
        rule_id="aws-access-key-id",
        rule_name="AWS Access Key ID",
        severity=Severity.HIGH,
        file="src/app.py",
        line=3,
        column=12,
        redacted=redact(AWS_DOC_KEY_ID),
        fingerprint=fingerprint("aws-access-key-id", "src/app.py", AWS_DOC_KEY_ID),
        message="AWS Access Key ID detected",
    )
    base.update(kw)
    return Finding(**base)


def dep_finding() -> Finding:
    return Finding(
        rule_id="GHSA-p6mc-m468-83gw",
        rule_name="Prototype Pollution in lodash",
        severity=Severity.HIGH,
        file="web/package-lock.json",
        line=14,
        column=1,
        redacted="lodash@4.17.15",
        fingerprint="f" * 64,
        kind="dependency",
        message="lodash 4.17.15 is affected by GHSA-p6mc-m468-83gw. Fixed in: 4.17.19.",
        extra={
            "package": "lodash",
            "version": "4.17.15",
            "ecosystem": "npm",
            "fixed_versions": ["4.17.19"],
            "aliases": ["CVE-2020-8203"],
            "url": "https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw",
        },
    )


def unpinned_finding() -> Finding:
    return Finding(
        rule_id="unpinned-dependency",
        rule_name="Unpinned dependency",
        severity=Severity.INFO,
        file="requirements.txt",
        line=6,
        column=1,
        redacted="numpy >=1.20",
        fingerprint="e" * 64,
        kind="dependency",
        message="numpy is not pinned",
    )


def mixed_result() -> ScanResult:
    return ScanResult(
        findings=[
            secret_finding(),
            secret_finding(
                file="old dir/settings.py",
                severity=Severity.CRITICAL,
                rule_id="github-pat",
                rule_name="GitHub PAT",
                commit="a" * 40,
                author_date="2024-02-03T04:05:06+00:00",
            ),
            dep_finding(),
            unpinned_finding(),
            secret_finding(rule_id="jwt", severity=Severity.MEDIUM, line=0, column=0),
        ],
        notes=["web/old/package-lock.json: lockfileVersion 1 is not supported"],
    )


def test_mixed_report_validates_against_official_schema():
    validate(sarif.build(mixed_result()))


def test_empty_report_validates():
    doc = sarif.build(ScanResult())
    validate(doc)
    assert doc["runs"][0]["results"] == []
    assert len(doc["runs"][0]["tool"]["driver"]["rules"]) == len(load_rules())


def test_rules_have_required_metadata_and_results_reference_them():
    doc = sarif.build(mixed_result())
    run = doc["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))
    for r in rules:
        assert r["shortDescription"]["text"]
        assert r["help"]["text"]
        assert r["defaultConfiguration"]["level"] in {"error", "warning", "note"}
        assert "security-severity" in r["properties"]
    for res in run["results"]:
        assert ids[res["ruleIndex"]] == res["ruleId"]
        assert res["partialFingerprints"]["repoguard/v1"]
        region = res["locations"][0]["physicalLocation"]["region"]
        assert region["startLine"] >= 1 and region["startColumn"] >= 1


@pytest.mark.parametrize(
    ("sev", "level"),
    [
        (Severity.CRITICAL, "error"),
        (Severity.HIGH, "error"),
        (Severity.MEDIUM, "warning"),
        (Severity.LOW, "note"),
        (Severity.INFO, "note"),
    ],
)
def test_level_mapping(sev, level):
    doc = sarif.build(ScanResult(findings=[secret_finding(severity=sev)]))
    assert doc["runs"][0]["results"][0]["level"] == level


def test_dependency_result_points_at_manifest_line_with_fix():
    doc = sarif.build(ScanResult(findings=[dep_finding()]))
    run = doc["runs"][0]
    (res,) = run["results"]
    loc = res["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "web/package-lock.json"
    assert loc["region"]["startLine"] == 14
    assert res["properties"]["fixed_versions"] == ["4.17.19"]
    rule = run["tool"]["driver"]["rules"][res["ruleIndex"]]
    assert "4.17.19" in rule["help"]["text"] and rule["helpUri"].startswith("https://osv.dev")


def test_history_result_mentions_commit_and_uri_is_encoded():
    doc = sarif.build(mixed_result())
    res = next(r for r in doc["runs"][0]["results"] if r["ruleId"] == "github-pat")
    assert res["properties"]["commit"] == "a" * 40
    assert "git history" in res["message"]["text"]
    uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "old%20dir/settings.py"


def test_raw_secret_never_in_sarif(tmp_path):
    (tmp_path / "a.py").write_text(f"key = '{AWS_DOC_KEY_ID}'\n")
    res = run_scan(tmp_path, Config(), ScanOptions(history=False, deps=False))
    text = sarif.dumps(res)
    assert AWS_DOC_KEY_ID not in text and "AKIA****LE" in text
    validate(json.loads(text))
