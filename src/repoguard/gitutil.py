"""The one place RepoGuard runs git.

Security notes:
* Arguments are always a list and ``shell=False``, so file names or refs that
  contain spaces, ``;`` or ``$(...)`` are passed to git verbatim and can never
  be interpreted by a shell (no command injection).
* The git binary is resolved once to an absolute path with ``shutil.which``.
* Every call has a timeout so a huge or broken repo cannot hang CI forever.
* User-supplied revisions/dates are rejected if they start with ``-``, so a
  value like ``--output=/etc/passwd`` cannot be smuggled in as a git option
  (argument injection is the list-form cousin of shell injection).
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import threading
from collections.abc import Iterator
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
            stdin=subprocess.DEVNULL,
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


def check_not_option(value: str, what: str) -> str:
    if value.startswith("-"):
        raise GitError(f"invalid {what} {value!r}: must not start with '-'")
    return value


def stream_git(root: str | Path, *args: str, timeout: float = 1800) -> Iterator[str]:
    """Yield git's stdout line by line (decoded, newline stripped).

    Streaming keeps memory flat on repositories whose full ``git log -p`` is
    gigabytes. stderr goes to a temp file rather than a pipe: if git filled
    an unread stderr pipe it would block forever (classic pipe deadlock). A
    timer kills git if it runs longer than ``timeout`` seconds.
    """
    with tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(
            [git_executable(), "-C", str(root), *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=err,
            shell=False,
        )
        timed_out = threading.Event()

        def _kill() -> None:
            timed_out.set()
            proc.kill()

        timer = threading.Timer(timeout, _kill)
        timer.start()
        try:
            if proc.stdout is None:  # pragma: no cover - stdout=PIPE guarantees a stream
                raise GitError("no stdout from git")
            for raw in proc.stdout:
                yield raw.decode("utf-8", "replace").rstrip("\r\n")
            proc.wait()
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdout.close()  # type: ignore[union-attr]
        if timed_out.is_set():
            raise GitError(f"git {args[0]} timed out after {timeout}s")
        if proc.returncode != 0:
            err.seek(0)
            msg = err.read().decode("utf-8", "replace").strip()
            raise GitError(f"git {args[0]} failed: {msg}")
