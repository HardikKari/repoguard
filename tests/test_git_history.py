from __future__ import annotations

import pytest
from fixtures.cases import ALNUM, AWS_DOC_KEY_ID, P, pem, rand
from typer.testing import CliRunner

from repoguard.cli import app
from repoguard.config import Config
from repoguard.gitutil import GitError, check_not_option, stream_git
from repoguard.scanner import ScanOptions, dedupe, scan_secrets
from repoguard.secrets.engine import SecretEngine
from repoguard.secrets.git_history import (
    RECORD,
    HistoryStats,
    build_log_args,
    parse_log,
    scan_history,
    unquote_path,
)

GH = P("ghp", "_", rand(ALNUM, 36))


def test_deleted_secret_found_in_history_not_working_tree(repo):
    repo.write("app/settings.py", "DEBUG = True\n")
    repo.commit("init")
    repo.write("app/settings.py", f"DEBUG = True\nAWS_KEY = '{AWS_DOC_KEY_ID}'\n")
    leak = repo.commit("add key", date="2024-02-03T04:05:06+00:00")
    repo.write("app/settings.py", "DEBUG = True\nAWS_KEY = os.environ['AWS_KEY']\n")
    repo.commit("remove key")

    no_hist = scan_secrets(repo.root, Config(), ScanOptions(history=False))
    assert no_hist.findings == []

    res = scan_secrets(repo.root, Config(), ScanOptions(history=True))
    (f,) = res.findings
    assert f.rule_id == "aws-access-key-id"
    assert f.file == "app/settings.py" and f.line == 2 and f.column == 12
    assert f.commit == leak
    assert f.author_date.startswith("2024-02-03T04:05:06")
    assert f.source == "history"
    assert res.history_stats.commits == 3


def test_secret_still_present_reported_once_with_introducing_commit(repo):
    repo.write("a.env", f"TOKEN={GH}\n")
    first = repo.commit("add")
    repo.write("b.txt", "unrelated\n")
    repo.commit("more")
    res = scan_secrets(repo.root, Config(), ScanOptions())
    (f,) = res.findings
    assert f.source == "working-tree"
    assert f.extra["introduced_in"] == first


def test_history_only_duplicates_keep_oldest_commit(repo):
    repo.write("k.txt", f"{GH}\n")
    oldest = repo.commit("add")
    repo.write("k.txt", "gone\n")
    repo.commit("rm")
    repo.write("k.txt", f"{GH}\n")
    repo.commit("re-add")
    repo.write("k.txt", "gone again\n")
    repo.commit("rm again")
    (f,) = scan_secrets(repo.root, Config(), ScanOptions()).findings
    assert f.commit == oldest


def test_since_commit_scans_only_newer_commits(repo):
    repo.write("old.txt", f"{AWS_DOC_KEY_ID}\n")
    repo.commit("old leak")
    repo.write("old.txt", "clean\n")
    base = repo.commit("cleanup")
    repo.write("new.txt", f"{GH}\n")
    repo.commit("new leak")
    repo.write("new.txt", "clean\n")
    repo.commit("cleanup 2")

    res = scan_secrets(repo.root, Config(), ScanOptions(since=base))
    assert [f.file for f in res.findings] == ["new.txt"]
    assert res.history_stats.commits == 2


def test_since_date(repo):
    repo.write("old.txt", f"{AWS_DOC_KEY_ID}\n")
    repo.commit("old", date="2020-01-01T00:00:00+00:00")
    repo.write("old.txt", "x\n")
    repo.commit("rm", date="2020-01-02T00:00:00+00:00")
    repo.write("new.txt", f"{GH}\n")
    repo.commit("new", date="2025-06-01T00:00:00+00:00")
    repo.write("new.txt", "x\n")
    repo.commit("rm", date="2025-06-02T00:00:00+00:00")
    res = scan_secrets(repo.root, Config(), ScanOptions(since="2024-01-01"))
    assert [f.file for f in res.findings] == ["new.txt"]


def test_max_commits(repo):
    repo.write("old.txt", f"{AWS_DOC_KEY_ID}\n")
    repo.commit("leak")
    repo.write("old.txt", "x\n")
    repo.commit("rm")
    res = scan_secrets(repo.root, Config(), ScanOptions(max_commits=1))
    assert res.findings == [] and res.history_stats.commits == 1


def test_multiline_private_key_in_history(repo):
    repo.write("keys/id_rsa", "# key\n" + pem("RSA") + "\n")
    c = repo.commit("oops")
    repo.git("rm", "-q", "keys/id_rsa")
    repo.commit("rm")
    (f,) = scan_secrets(repo.root, Config(), ScanOptions()).findings
    assert (f.rule_id, f.file, f.line, f.commit) == ("private-key", "keys/id_rsa", 2, c)


def test_subdirectory_scan_uses_relative_paths(repo):
    repo.write("svc/a/conf.py", f"k = '{AWS_DOC_KEY_ID}'\n")
    repo.write("other/x.py", f"k = '{GH}'\n")
    repo.commit("add")
    repo.write("svc/a/conf.py", "k = None\n")
    repo.commit("rm")
    res = scan_secrets(repo.root / "svc", Config(), ScanOptions())
    assert [(f.file, f.source) for f in res.findings] == [("a/conf.py", "history")]


def test_empty_repo_and_non_repo(repo, tmp_path_factory):
    res = scan_secrets(repo.root, Config(), ScanOptions())
    assert res.findings == []
    plain = tmp_path_factory.mktemp("plain")
    (plain / "f.txt").write_text("hello")
    res = scan_secrets(plain, Config(), ScanOptions())
    assert res.notes and "not a git repository" in res.notes[0]


def test_since_rejects_option_injection(repo):
    repo.commit("init")
    with pytest.raises(GitError, match="must not start with"):
        build_log_args(repo.root, "--output=/tmp/pwned", None)
    with pytest.raises(GitError):
        check_not_option("-x", "rev")


def test_unknown_since_ref_treated_as_date_and_git_errors_surface(repo):
    repo.commit("init")
    args = build_log_args(repo.root, "2 weeks ago", 5)
    assert "--since=2 weeks ago" in args and "--max-count=5" in args
    with pytest.raises(GitError, match="failed"):
        list(stream_git(repo.root, "log", "not-a-real-ref-xyz"))


def test_stream_git_timeout(tmp_path, monkeypatch):
    fake = tmp_path / "slow-git"
    fake.write_text("#!/bin/sh\nsleep 10\n")
    fake.chmod(0o755)
    monkeypatch.setattr("repoguard.gitutil.git_executable", lambda: str(fake))
    with pytest.raises(GitError, match="timed out"):
        list(stream_git(tmp_path, "log", timeout=0.3))


def test_cli_history_flags(repo):
    repo.write("x.txt", f"{AWS_DOC_KEY_ID}\n")
    c = repo.commit("leak")
    repo.write("x.txt", "x\n")
    repo.commit("rm")
    runner = CliRunner()
    res = runner.invoke(app, ["scan", str(repo.root)])
    assert res.exit_code == 1 and c[:10] in res.output
    res = runner.invoke(app, ["scan", str(repo.root), "--no-history"])
    assert res.exit_code == 0
    res = runner.invoke(app, ["scan", str(repo.root), "--since", "-oops"])
    assert res.exit_code == 2


# --- parser unit tests on hand-written diffs ---------------------------------

SAMPLE_LOG = f"""{RECORD}abc123 2024-01-01T00:00:00+00:00

diff --git a/f.txt b/f.txt
index 1..2 100644
--- a/f.txt
+++ b/f.txt
@@ -3,0 +4,2 @@
+line four
+++ b/not-a-header
@@ -10 +11 @@
-old
+line eleven
\\ No newline at end of file
diff --git a/gone.txt b/gone.txt
deleted file mode 100644
--- a/gone.txt
+++ /dev/null
@@ -1 +0,0 @@
-bye
diff --git "a/sp ace\\tx.txt" "b/sp ace\\tx.txt"
--- /dev/null
+++ "b/sp ace\\tx.txt"
@@ -0,0 +1 @@
+hi
{RECORD}def456 2023-01-01T00:00:00+00:00

diff --git a/bin.png b/bin.png
Binary files /dev/null and b/bin.png differ
"""


def test_parse_log_tracks_line_numbers_and_ignores_fake_headers():
    # split("\n"), not splitlines(): splitlines() also breaks on \x1e (our RECORD)
    blocks = list(parse_log(SAMPLE_LOG.split("\n")))
    assert [(b.commit, b.path) for b in blocks] == [
        ("abc123", "f.txt"),
        ("abc123", "sp ace\tx.txt"),
    ]
    f = blocks[0]
    assert f.lines == ["line four", "++ b/not-a-header", "line eleven"]
    assert f.numbers == [4, 5, 11]
    assert f.author_date == "2024-01-01T00:00:00+00:00"


def test_unquote_path_utf8_octal():
    assert unquote_path('"b/caf\\303\\251.txt"') == "café.txt"
    assert unquote_path("b/plain.txt") == "plain.txt"


def test_scan_history_size_limit_and_path_filter(repo):
    repo.write("big.txt", "x" * 500 + f"\n{AWS_DOC_KEY_ID}\n")
    repo.write("vendor/lib.js", f"k='{AWS_DOC_KEY_ID}'\n")
    repo.commit("add")
    stats = HistoryStats()
    out = scan_history(
        repo.root,
        SecretEngine(),
        max_bytes=100,
        path_ignored=lambda p: p.startswith("vendor/"),
        stats=stats,
    )
    assert out == [] and stats.too_large == 1 and stats.skipped_paths == 1


def test_dedupe_pure():
    assert dedupe([], []) == []


def test_head_only_ignores_other_branches(repo):
    repo.write("ok.txt", "hello\n")
    repo.commit("init")
    repo.git("switch", "-q", "-c", "feature")
    repo.write("leak.txt", f"{AWS_DOC_KEY_ID}\n")
    repo.commit("leak on feature")
    repo.git("switch", "-q", "main")
    all_refs = scan_secrets(repo.root, Config(), ScanOptions())
    assert [f.file for f in all_refs.findings] == ["leak.txt"]
    head = scan_secrets(repo.root, Config(), ScanOptions(all_branches=False))
    assert head.findings == []
    runner = CliRunner()
    assert runner.invoke(app, ["scan", str(repo.root), "--no-deps"]).exit_code == 1
    res = runner.invoke(app, ["scan", str(repo.root), "--no-deps", "--head-only"])
    assert res.exit_code == 0
