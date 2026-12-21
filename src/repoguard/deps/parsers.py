"""Parse dependency manifests and lockfiles into (name, version, ecosystem).

Supported:
* ``requirements*.txt`` (and ``requirements/*.txt``): PyPI. Only exact pins
  (``==``/``===``) can be checked; anything else is reported as an
  info-level "unpinned" finding, because a range like ``>=2.0`` resolves to a
  different version on every install and cannot be looked up precisely.
* ``package-lock.json`` lockfile v2/v3: npm, from the ``packages`` map.
* ``poetry.lock``: PyPI.

Every dependency keeps the manifest line it came from, so reports (and
SARIF) can point at the exact line to change.

Lockfiles are preferred over manifests because they list the *resolved*
versions, including transitive dependencies, which is what actually ships.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import PurePosixPath


class ParseError(ValueError):
    pass


@dataclass(frozen=True)
class Dependency:
    name: str
    version: str | None  # None when not pinned
    ecosystem: str  # OSV ecosystem name: "PyPI", "npm"
    file: str
    line: int
    spec: str = ""  # original version specifier, for unpinned reports
    dev: bool = False

    @property
    def pinned(self) -> bool:
        return self.version is not None


@dataclass
class ParseResult:
    dependencies: list[Dependency] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def normalize_pypi(name: str) -> str:
    """PEP 503 normalization: ``Django_REST.framework`` -> ``django-rest-framework``."""
    return re.sub(r"[-_.]+", "-", name).lower()


# --- requirements.txt ---------------------------------------------------------

_REQ = re.compile(r"([A-Za-z0-9][A-Za-z0-9._\-]{0,200})[ \t]*(\[[^\]]{0,200}\])?[ \t]*(.*)")
_PIN = re.compile(r"===?[ \t]*([A-Za-z0-9][A-Za-z0-9._+!\-]{0,100})")


def _logical_lines(text: str):
    """Yield (first_line_number, line) joining backslash continuations."""
    buf: list[str] = []
    start = 0
    for i, raw in enumerate(text.splitlines(), start=1):
        if not buf:
            start = i
        if raw.rstrip().endswith("\\"):
            buf.append(raw.rstrip()[:-1])
            continue
        buf.append(raw)
        yield start, " ".join(buf)
        buf = []
    if buf:
        yield start, " ".join(buf)


def parse_requirements(text: str, path: str) -> ParseResult:
    res = ParseResult()
    for lineno, line in _logical_lines(text):
        line = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].strip()
        if not line or line.startswith("-"):
            continue  # blank, comment, or option such as -r / -e / --index-url
        if "://" in line or line.startswith((".", "/")):
            continue  # direct URL or local path: no registry version to check
        m = _REQ.fullmatch(line)
        if not m:
            continue
        name = normalize_pypi(m.group(1))
        spec = m.group(3).split(";", 1)[0]  # drop environment markers
        spec = re.sub(r"--hash[= ]\S+", "", spec).strip()
        pin = _PIN.fullmatch(spec)
        version = pin.group(1) if pin and "*" not in spec else None
        res.dependencies.append(Dependency(name, version, "PyPI", path, lineno, spec))
    return res


# --- package-lock.json ----------------------------------------------------------

_LOCK_KEY = re.compile(r'^\s*"((?:[^"\\]|\\.){1,500})"\s*:\s*\{')


def parse_package_lock(text: str, path: str) -> ParseResult:
    res = ParseResult()
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"{path}: invalid JSON: {exc}") from exc
    packages = data.get("packages")
    if not isinstance(packages, dict):
        version = data.get("lockfileVersion")
        res.notes.append(
            f"{path}: lockfileVersion {version} has no 'packages' map; only v2/v3 are "
            "supported (run `npm install --lockfile-version 3` to upgrade)"
        )
        return res
    # map "node_modules/x" keys to their line numbers (json.loads loses them)
    key_lines: dict[str, int] = {}
    for i, raw in enumerate(text.splitlines(), start=1):
        m = _LOCK_KEY.match(raw)
        if m and m.group(1).startswith("node_modules/"):
            key_lines.setdefault(m.group(1), i)
    for key, meta in packages.items():
        if not key or not isinstance(meta, dict) or meta.get("link"):
            continue  # "" is the root project; links point at workspace folders
        if "node_modules/" not in key:
            continue  # workspace package source folder, not an installed dependency
        version = meta.get("version")
        if not isinstance(version, str):
            continue
        name = meta.get("name") or key.rsplit("node_modules/", 1)[1]
        res.dependencies.append(
            Dependency(name, version, "npm", path, key_lines.get(key, 1), dev=bool(meta.get("dev")))
        )
    return res


# --- poetry.lock ------------------------------------------------------------------

_POETRY_NAME = re.compile(r'^name\s*=\s*"([^"]{1,200})"')


def parse_poetry_lock(text: str, path: str) -> ParseResult:
    res = ParseResult()
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ParseError(f"{path}: invalid TOML: {exc}") from exc
    lines: dict[str, int] = {}
    in_pkg = False
    for i, raw in enumerate(text.splitlines(), start=1):
        if raw.strip() == "[[package]]":
            in_pkg = True
        elif in_pkg and (m := _POETRY_NAME.match(raw)):
            lines.setdefault(normalize_pypi(m.group(1)), i)
            in_pkg = False
    for pkg in data.get("package", []):
        name, version = pkg.get("name"), pkg.get("version")
        if not name or not version:
            continue
        source = pkg.get("source", {})
        if source.get("type") in {"git", "directory", "file", "url"}:
            continue  # not from the registry: OSV cannot match it
        norm = normalize_pypi(name)
        res.dependencies.append(
            Dependency(
                norm,
                version,
                "PyPI",
                path,
                lines.get(norm, 1),
                dev=pkg.get("category") == "dev",
            )
        )
    return res


# --- dispatch -------------------------------------------------------------------


def parser_for(path: str):
    p = PurePosixPath(path)
    name = p.name.lower()
    if name == "package-lock.json":
        return parse_package_lock
    if name == "poetry.lock":
        return parse_poetry_lock
    if name.endswith(".txt") and (
        name.startswith("requirements") or p.parent.name.lower() == "requirements"
    ):
        return parse_requirements
    return None
