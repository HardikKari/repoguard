"""Load ``.repoguard.toml`` and build the allowlist.

Example::

    [scan]
    max_file_size = 1000000   # bytes; larger files are skipped
    history = true            # also scan git history by default
    max_commits = 5000        # optional cap on commits walked
    deps = true               # check lockfiles against OSV.dev
    fail_on = "medium"        # exit 1 at/above: low | medium | high | critical

    [allowlist]
    paths = ["tests/fixtures/**", "*.lock"]
    regexes = ["^AKIA[A-Z0-9]{12}EXAMPLE$"]   # matched against the secret
    fingerprints = ["3f1c...e9"]               # from a previous report
    vulns = ["GHSA-xxxx-xxxx-xxxx", "CVE-2024-1234"]  # accepted dependency risks

Plus, on any line: ``# repoguard:ignore`` (or ``// repoguard:ignore`` etc.).

Design notes:
* Unknown keys are an error, not silently ignored. A typo such as
  ``[allowlist] path = [...]`` would otherwise disable nothing and the user
  would believe their fixtures are excluded.
* Fingerprints let a team accept a known finding without ever writing the
  secret itself into the config file.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from repoguard.models import Severity, fingerprint
from repoguard.secrets.files import DEFAULT_MAX_BYTES

CONFIG_FILENAME = ".repoguard.toml"
INLINE_IGNORE = "repoguard:ignore"

_ALLOWED_KEYS: dict[str, set[str]] = {
    "scan": {"max_file_size", "history", "max_commits", "deps", "fail_on"},
    "allowlist": {"paths", "regexes", "fingerprints", "vulns"},
}


class ConfigError(ValueError):
    pass


def glob_to_regex(glob: str) -> re.Pattern[str]:
    """Translate a path glob to a regex.

    ``**`` matches across directories, ``*`` and ``?`` stay within one path
    segment. A glob without ``/`` matches the file name in any directory
    (like .gitignore), so ``*.lock`` matches ``a/b/poetry.lock``.
    """
    g = glob.strip().removeprefix("./")
    anchored = "/" in g.rstrip("/")
    if g.endswith("/"):
        g += "**"
    out: list[str] = []
    i = 0
    while i < len(g):
        if g.startswith("**/", i):
            out.append("(?:[^/]*/)*")
            i += 3
        elif g.startswith("**", i):
            out.append(".*")
            i += 2
        elif g[i] == "*":
            out.append("[^/]*")
            i += 1
        elif g[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(g[i]))
            i += 1
    body = "".join(out)
    return re.compile(body if anchored else f"(?:.*/)?{body}")


@dataclass
class Allowlist:
    paths: list[str] = field(default_factory=list)
    regexes: list[str] = field(default_factory=list)
    fingerprints: set[str] = field(default_factory=set)
    vulns: set[str] = field(default_factory=set)
    suppressed: int = 0

    def __post_init__(self) -> None:
        self._path_res = [glob_to_regex(p) for p in self.paths]
        try:
            self._secret_res = [re.compile(r) for r in self.regexes]
        except re.error as exc:
            raise ConfigError(f"invalid allowlist regex: {exc}") from exc

    def ignores_path(self, path: str) -> bool:
        p = PurePosixPath(path).as_posix()
        return any(r.fullmatch(p) for r in self._path_res)

    def ignores_vuln(self, vuln_id: str, aliases: list[str], fp: str) -> bool:
        """Dependency findings: allowlisted by OSV id, any alias (CVE), or fingerprint."""
        ids = {vuln_id.upper(), *(a.upper() for a in aliases)}
        hit = bool(ids & self.vulns) or fp in self.fingerprints
        if hit:
            self.suppressed += 1
        return hit

    def __call__(self, rule: Any, secret: str, path: str, line: str) -> bool:
        """Engine allow-hook: True means "suppress this match"."""
        hit = (
            INLINE_IGNORE in line
            or self.ignores_path(path)
            or any(r.search(secret) for r in self._secret_res)
            or fingerprint(rule.id, path, secret) in self.fingerprints
        )
        if hit:
            self.suppressed += 1
        return hit


@dataclass
class Config:
    max_file_size: int = DEFAULT_MAX_BYTES
    history: bool = True
    max_commits: int | None = None
    deps: bool = True
    fail_on: Severity = Severity.MEDIUM
    allowlist: Allowlist = field(default_factory=Allowlist)
    source: Path | None = None


def _str_list(section: dict[str, Any], key: str) -> list[str]:
    value = section.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"[allowlist] {key} must be a list of strings")
    return value


def parse_config(data: dict[str, Any], source: Path | None = None) -> Config:
    for section, value in data.items():
        if section not in _ALLOWED_KEYS:
            raise ConfigError(f"unknown section [{section}] in {source or 'config'}")
        if not isinstance(value, dict):
            raise ConfigError(f"[{section}] must be a table")
        unknown = set(value) - _ALLOWED_KEYS[section]
        if unknown:
            raise ConfigError(f"unknown key(s) in [{section}]: {', '.join(sorted(unknown))}")

    scan = data.get("scan", {})
    cfg = Config(source=source)
    if "max_file_size" in scan:
        if not isinstance(scan["max_file_size"], int) or scan["max_file_size"] <= 0:
            raise ConfigError("[scan] max_file_size must be a positive integer")
        cfg.max_file_size = scan["max_file_size"]
    if "history" in scan:
        if not isinstance(scan["history"], bool):
            raise ConfigError("[scan] history must be true or false")
        cfg.history = scan["history"]
    if "max_commits" in scan:
        if not isinstance(scan["max_commits"], int) or scan["max_commits"] <= 0:
            raise ConfigError("[scan] max_commits must be a positive integer")
        cfg.max_commits = scan["max_commits"]

    if "deps" in scan:
        if not isinstance(scan["deps"], bool):
            raise ConfigError("[scan] deps must be true or false")
        cfg.deps = scan["deps"]

    if "fail_on" in scan:
        try:
            cfg.fail_on = Severity.parse(str(scan["fail_on"]))
        except ValueError as exc:
            raise ConfigError(f"[scan] fail_on: {exc}") from exc
        if cfg.fail_on is Severity.INFO:
            raise ConfigError("[scan] fail_on must be low, medium, high or critical")

    allow = data.get("allowlist", {})
    fps = _str_list(allow, "fingerprints")
    cfg.allowlist = Allowlist(
        paths=_str_list(allow, "paths"),
        regexes=_str_list(allow, "regexes"),
        fingerprints={f.lower() for f in fps},
        vulns={v.upper() for v in _str_list(allow, "vulns")},
    )
    return cfg


def load_config(root: str | Path, path: str | Path | None = None) -> Config:
    """Load ``path`` if given, else ``<root>/.repoguard.toml`` if it exists."""
    root = Path(root)
    if path is not None:
        cfg_path = Path(path)
        if not cfg_path.is_file():
            raise ConfigError(f"config file not found: {cfg_path}")
    else:
        base = root.parent if root.is_file() else root
        cfg_path = base / CONFIG_FILENAME
        if not cfg_path.is_file():
            return Config()
    try:
        data = tomllib.loads(cfg_path.read_text("utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{cfg_path}: invalid TOML: {exc}") from exc
    return parse_config(data, cfg_path)
