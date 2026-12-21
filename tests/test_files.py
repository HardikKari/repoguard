from __future__ import annotations

import subprocess

from fixtures.cases import AWS_DOC_KEY_ID
from typer.testing import CliRunner

from repoguard.cli import app
from repoguard.config import Config
from repoguard.scanner import ScanOptions, scan_secrets
from repoguard.secrets.files import SkipStats, is_git_repo, iter_text_files, list_files


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, shell=False)


def make_tree(root):
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text(f'KEY = "{AWS_DOC_KEY_ID}"\n')
    (root / "src" / "clean.py").write_text("print('hello')\n")
    (root / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00" + AWS_DOC_KEY_ID.encode())
    (root / "big.txt").write_text("x" * 2000 + AWS_DOC_KEY_ID)
    (root / "node_modules").mkdir()
    (root / "node_modules" / "dep.js").write_text(f"k='{AWS_DOC_KEY_ID}'")


def test_walk_skips_binary_large_and_vendor_dirs(tmp_path):
    make_tree(tmp_path)
    stats = SkipStats()
    files = dict(iter_text_files(tmp_path, max_bytes=1000, stats=stats))
    assert set(files) == {"src/app.py", "src/clean.py"}
    assert stats.binary == 1 and stats.too_large == 1


def test_git_repo_respects_gitignore(tmp_path):
    make_tree(tmp_path)
    (tmp_path / ".gitignore").write_text("node_modules/\nsecret.env\n")
    (tmp_path / "secret.env").write_text(f"K={AWS_DOC_KEY_ID}")
    _git(tmp_path, "init", "-q")
    assert is_git_repo(tmp_path)
    files = list_files(tmp_path)
    assert "secret.env" not in files
    assert "node_modules/dep.js" not in files
    assert "src/app.py" in files  # untracked but not ignored still scanned


def test_single_file_target(tmp_path):
    f = tmp_path / "one.py"
    f.write_text(f"k = '{AWS_DOC_KEY_ID}'")
    assert [p for p, _ in iter_text_files(f)] == ["one.py"]


def test_scan_working_tree_finds_secret(tmp_path):
    make_tree(tmp_path)
    opts = ScanOptions(history=False, max_file_size=1000)
    findings = scan_secrets(tmp_path, Config(), opts).findings
    assert [(f.file, f.rule_id) for f in findings] == [("src/app.py", "aws-access-key-id")]


def test_cli_scan_exit_codes_and_redaction(tmp_path):
    make_tree(tmp_path)
    runner = CliRunner()
    res = runner.invoke(app, ["scan", str(tmp_path), "--max-file-size", "1000"])
    assert res.exit_code == 1
    assert "aws-access-key-id" in res.output
    assert AWS_DOC_KEY_ID not in res.output
    assert "AKIA****LE" in res.output
    clean = tmp_path / "src" / "clean.py"
    assert runner.invoke(app, ["scan", str(clean)]).exit_code == 0


def test_cli_rules_and_version():
    runner = CliRunner()
    res = runner.invoke(app, ["rules"])
    assert res.exit_code == 0 and "github-pat" in res.output
    res = runner.invoke(app, ["version"])
    assert res.exit_code == 0 and "0.1.0" in res.output
