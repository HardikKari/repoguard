from __future__ import annotations

import pytest
from fixtures.cases import ALNUM, AWS_DOC_KEY_ID, P, rand
from typer.testing import CliRunner

from repoguard.cli import app
from repoguard.config import (
    Allowlist,
    Config,
    ConfigError,
    glob_to_regex,
    load_config,
    parse_config,
)
from repoguard.scanner import ScanOptions, scan_secrets
from repoguard.secrets.engine import SecretEngine

GH = P("ghp", "_", rand(ALNUM, 36))


@pytest.mark.parametrize(
    ("glob", "path", "expected"),
    [
        ("tests/fixtures/**", "tests/fixtures/a/b.py", True),
        ("tests/fixtures/**", "tests/fixtures.py", False),
        ("tests/fixtures/", "tests/fixtures/x.txt", True),
        ("docs/*.md", "docs/a.md", True),
        ("docs/*.md", "docs/sub/a.md", False),
        ("**/*.lock", "a/b/poetry.lock", True),
        ("**/*.lock", "poetry.lock", True),
        ("*.lock", "deep/dir/yarn.lock", True),  # no slash -> any directory
        ("./src/?.py", "src/a.py", True),
        ("./src/?.py", "src/ab.py", False),
        ("secret[1].txt", "secret[1].txt", True),  # brackets are literal
    ],
)
def test_glob_semantics(glob, path, expected):
    assert bool(glob_to_regex(glob).fullmatch(path)) is expected


def _scan_text(allow, text, path="src/app.py"):
    return SecretEngine(allow=allow).scan_text(text, path)


def test_inline_ignore_comment():
    allow = Allowlist()
    text = f"k = '{AWS_DOC_KEY_ID}'  # repoguard:ignore\nj = '{GH}' // other\n"
    assert [f.rule_id for f in _scan_text(allow, text)] == ["github-pat"]
    assert allow.suppressed == 1


def test_inline_ignore_on_private_key_header_line():
    pem = P("-----BEGIN RSA PRIVATE", " KEY-----")
    body = "\n".join(rand(ALNUM, 64) for _ in range(3))
    tail = P("-----END RSA PRIVATE", " KEY-----")
    text = f"{pem}  repoguard:ignore\n{body}\n{tail}\n"
    assert _scan_text(Allowlist(), text) == []


def test_regex_allowlist_matches_secret_not_line():
    allow = Allowlist(regexes=[r"EXAMPLE$"])
    assert _scan_text(allow, f"k = '{AWS_DOC_KEY_ID}'") == []
    assert len(_scan_text(allow, f"k = '{GH}'  # EXAMPLE")) == 1


def test_fingerprint_allowlist():
    (f,) = _scan_text(Allowlist(), f"t = {GH}")
    allow = Allowlist(fingerprints={f.fingerprint})
    assert _scan_text(allow, f"t = {GH}") == []
    # same secret in another file is a different fingerprint: still reported
    assert len(_scan_text(allow, f"t = {GH}", path="other.py")) == 1


def test_path_allowlist_in_working_tree_and_history(repo):
    repo.write("tests/fixtures/keys.txt", f"{AWS_DOC_KEY_ID}\n")
    repo.write("src/app.py", f"T = '{GH}'\n")
    repo.commit("add")
    repo.write("tests/fixtures/keys.txt", "x\n")
    repo.commit("rm fixture")
    cfg = Config(allowlist=Allowlist(paths=["tests/fixtures/**"]))
    res = scan_secrets(repo.root, cfg, ScanOptions())
    assert [f.file for f in res.findings] == ["src/app.py"]


def test_load_config_from_repo_root(tmp_path):
    (tmp_path / ".repoguard.toml").write_text(
        """
[scan]
max_file_size = 2048
history = false
max_commits = 10

[allowlist]
paths = ["vendor/**"]
regexes = ["^AKIA.*EXAMPLE$"]
fingerprints = ["ABCDEF"]
"""
    )
    cfg = load_config(tmp_path)
    assert cfg.max_file_size == 2048 and cfg.history is False and cfg.max_commits == 10
    assert cfg.allowlist.ignores_path("vendor/x/y.js")
    assert cfg.allowlist.fingerprints == {"abcdef"}
    assert load_config(tmp_path / ".repoguard.toml").source is not None  # file target


def test_missing_config_gives_defaults(tmp_path):
    cfg = load_config(tmp_path)
    assert cfg.history is True and cfg.source is None


@pytest.mark.parametrize(
    ("data", "msg"),
    [
        ({"allowlist": {"path": ["x"]}}, "unknown key"),
        ({"alowlist": {}}, "unknown section"),
        ({"scan": []}, "must be a table"),
        ({"scan": {"max_file_size": 0}}, "positive integer"),
        ({"scan": {"history": "yes"}}, "true or false"),
        ({"scan": {"max_commits": -1}}, "positive integer"),
        ({"allowlist": {"paths": "tests/"}}, "list of strings"),
        ({"allowlist": {"regexes": ["("]}}, "invalid allowlist regex"),
    ],
)
def test_config_validation(data, msg):
    with pytest.raises(ConfigError, match=msg):
        parse_config(data)


def test_config_file_errors(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path, tmp_path / "nope.toml")
    bad = tmp_path / ".repoguard.toml"
    bad.write_text("[scan\n")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(tmp_path)


def test_cli_uses_config_and_reports_errors(tmp_path):
    (tmp_path / "a.py").write_text(f"k = '{AWS_DOC_KEY_ID}'\n")
    runner = CliRunner()
    assert runner.invoke(app, ["scan", str(tmp_path)]).exit_code == 1
    cfg = tmp_path / "rg.toml"
    cfg.write_text('[allowlist]\npaths = ["*.py"]\n')
    assert runner.invoke(app, ["scan", str(tmp_path), "--config", str(cfg)]).exit_code == 0
    cfg.write_text("[allowlist]\nbogus = 1\n")
    res = runner.invoke(app, ["scan", str(tmp_path), "--config", str(cfg)])
    assert res.exit_code == 2
