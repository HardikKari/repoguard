from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull,  # ignore the developer's global git config
    "GIT_CONFIG_NOSYSTEM": "1",
}


class GitRepo:
    """A throwaway git repository in tmp_path."""

    def __init__(self, root: Path):
        self.root = root
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str, date: str | None = None) -> str:
        env = {**os.environ, **GIT_ENV}
        if date:
            env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
        out = subprocess.run(
            ["git", *args], cwd=self.root, env=env, check=True, capture_output=True, text=True
        )
        return out.stdout.strip()

    def write(self, rel: str, text: str) -> None:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def commit(self, message: str, date: str = "2024-01-01T12:00:00+00:00") -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message, date=date)
        return self.git("rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path, monkeypatch) -> GitRepo:
    for k, v in GIT_ENV.items():  # RepoGuard's own git calls see the same isolation
        monkeypatch.setenv(k, v)
    return GitRepo(tmp_path)


@pytest.fixture(autouse=True)
def _no_network_and_private_cache(monkeypatch, tmp_path_factory):
    """No test may reach the real network, and none may touch ~/.cache."""
    import socket

    def guard(*args, **kwargs):
        raise RuntimeError("real network access attempted in tests")

    monkeypatch.setattr(socket.socket, "connect", guard)
    monkeypatch.setattr(socket, "create_connection", guard)
    monkeypatch.setenv("REPOGUARD_CACHE_DIR", str(tmp_path_factory.mktemp("osv-cache")))


@pytest.fixture(autouse=True)
def _wide_console(monkeypatch):
    """Rich wraps long rule ids at the default 80 columns; tests assert on text."""
    from repoguard import cli

    monkeypatch.setattr(cli.console, "width", 200)
