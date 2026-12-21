"""The one place RepoGuard runs git.

Security notes:
* Arguments are always a list and ``shell=False``, so file names or refs that
  contain spaces, ``;`` or ``$(...)`` are passed to git verbatim and can never
  be interpreted by a shell (no command injection).
* The git binary is resolved once to an absolute path with ``shutil.which``.
* Every call has a timeout so a huge or broken repo cannot hang CI forever.
"""

from __future__ import annotations

import shutil
import subprocess
from functools import cache
from pathlib import Path


class GitError(RuntimeError):
    pass


@cache
def git_executable() -> str:
    path = shutil.which("git")
    if not path:
        raise GitError("git executable not found on PATH")
    return path


def run_git(
    root: str | Path, *args: str, timeout: float = 300, check: bool = True
) -> subprocess.CompletedProcess[bytes]:
    try:
        proc = subprocess.run(
            [git_executable(), "-C", str(root), *args],
            capture_output=True,
            timeout=timeout,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"git {args[0]} timed out after {timeout}s") from exc
    if check and proc.returncode != 0:
        msg = proc.stderr.decode("utf-8", "replace").strip()
        raise GitError(f"git {args[0]} failed: {msg}")
    return proc
