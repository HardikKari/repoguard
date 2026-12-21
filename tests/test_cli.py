"""CLI contract: formats, --output, --fail-on and exit codes 0 / 1 / 2."""

from __future__ import annotations

import json

import pytest
from fixtures.cases import ALNUM, AWS_DOC_KEY_ID, P, rand
from typer.testing import CliRunner

from repoguard.cli import app

RUNNER = CliRunner()
JWT_LIKE = P("eyJ", rand(ALNUM, 20), ".eyJ", rand(ALNUM, 30), ".", rand(ALNUM, 32))


@pytest.fixture
def tree(tmp_path):
    """One high finding (AWS key id) and one medium finding (JWT)."""
    (tmp_path / "high.py").write_text(f"k = '{AWS_DOC_KEY_ID}'\n")
    (tmp_path / "medium.txt").write_text(f"Authorization: Bearer {JWT_LIKE}\n")
    return tmp_path


def scan(*args: str):
    return RUNNER.invoke(app, ["scan", *args, "--no-deps"])


@pytest.mark.parametrize(
    ("fail_on", "code"),
    [("low", 1), ("medium", 1), ("high", 1), ("critical", 0)],
)
def test_fail_on_thresholds(tree, fail_on, code):
    res = scan(str(tree), "--fail-on", fail_on)
    assert res.exit_code == code, res.output


def test_default_threshold_is_medium(tree):
    (tree / "high.py").unlink()
    assert scan(str(tree)).exit_code == 1  # medium JWT still fails by default
    assert scan(str(tree), "--fail-on", "high").exit_code == 0


def test_info_findings_never_fail(tmp_path):
    (tmp_path / "requirements.txt").write_text("numpy>=1.0\n")
    res = RUNNER.invoke(app, ["scan", str(tmp_path), "--fail-on", "low", "--no-cache"])
    assert res.exit_code == 0, res.output  # unpinned is info; no pinned deps -> no OSV call
    assert "unpinned-dependency" in res.output


def test_clean_tree_exits_zero(tmp_path):
    (tmp_path / "ok.py").write_text("print('hi')\n")
    res = scan(str(tmp_path))
    assert res.exit_code == 0 and "no findings" in res.output and "PASS" in res.output


def test_json_to_stdout_is_pure_json(tree):
    res = scan(str(tree), "--format", "json")
    assert res.exit_code == 1
    doc = json.loads(res.stdout)  # stdout only: summary went to stderr
    assert doc["schema_version"] == 1 and doc["tool"]["name"] == "repoguard"
    s = doc["summary"]
    assert s["total"] == 2 and s["failed"] is True and s["fail_on"] == "medium"
    assert s["by_severity"]["high"] == 1 and s["by_severity"]["medium"] == 1
    assert [f["severity"] for f in doc["findings"]] == ["high", "medium"]
    assert AWS_DOC_KEY_ID not in res.stdout
    assert "FAIL" in res.stderr


def test_sarif_output_file(tree, tmp_path_factory):
    out = tmp_path_factory.mktemp("out") / "repoguard.sarif"
    res = scan(str(tree), "-f", "sarif", "-o", str(out), "--fail-on", "critical")
    assert res.exit_code == 0
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0" and len(doc["runs"][0]["results"]) == 2
    assert res.stdout == ""  # nothing but the report file
    assert "report written to" in res.stderr


def test_console_output_file_has_no_ansi(tree, tmp_path_factory):
    out = tmp_path_factory.mktemp("out") / "report.txt"
    res = scan(str(tree), "-o", str(out))
    text = out.read_text()
    assert res.exit_code == 1
    assert "aws-access-key-id" in text and "\x1b[" not in text and "FAIL" in text


def test_invalid_fail_on_is_usage_error(tree):
    res = scan(str(tree), "--fail-on", "info")
    assert res.exit_code == 2


def test_config_fail_on_and_flag_precedence(tree):
    (tree / ".repoguard.toml").write_text('[scan]\nfail_on = "critical"\nhistory = false\n')
    assert scan(str(tree)).exit_code == 0
    assert scan(str(tree), "--fail-on", "high").exit_code == 1
    (tree / ".repoguard.toml").write_text('[scan]\nfail_on = "info"\n')
    assert scan(str(tree)).exit_code == 2
    (tree / ".repoguard.toml").write_text('[scan]\nfail_on = "urgent"\n')
    assert scan(str(tree)).exit_code == 2


def test_unexpected_crash_is_exit_2_not_1(tree, monkeypatch):
    def boom(*a, **k):
        raise ZeroDivisionError("bug")

    monkeypatch.setattr("repoguard.cli.run_scan", boom)
    res = scan(str(tree))
    assert res.exit_code == 2 and "internal error" in res.output


def test_unwritable_output_is_exit_2(tree):
    res = scan(str(tree), "-f", "json", "-o", str(tree / "missing-dir" / "x.json"))
    assert res.exit_code == 2


def test_missing_path_is_usage_error(tmp_path):
    assert scan(str(tmp_path / "nope")).exit_code == 2


def test_history_finding_shows_commit_in_console(repo):
    repo.write("a.txt", f"{AWS_DOC_KEY_ID}\n")
    sha = repo.commit("leak")
    repo.write("a.txt", "x\n")
    repo.commit("rm")
    res = scan(str(repo.root))
    assert res.exit_code == 1 and sha[:10] in res.output
    repo.write("b.txt", f"{AWS_DOC_KEY_ID}\n")
    repo.commit("leak again")
    res = scan(str(repo.root), "-f", "json")
    sources = {f["source"] for f in json.loads(res.stdout)["findings"]}
    assert sources == {"working-tree", "history"}


def test_sarif_side_output_alongside_console(tree, tmp_path_factory):
    out = tmp_path_factory.mktemp("out") / "side.sarif"
    res = scan(str(tree), "--sarif", str(out))
    assert res.exit_code == 1
    assert "aws-access-key-id" in res.stdout  # console report still printed
    doc = json.loads(out.read_text())
    assert len(doc["runs"][0]["results"]) == 2
