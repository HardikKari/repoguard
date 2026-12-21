from __future__ import annotations

from pathlib import Path

import pytest

from repoguard.deps.parsers import (
    ParseError,
    normalize_pypi,
    parse_package_lock,
    parse_poetry_lock,
    parse_requirements,
    parser_for,
)

FIX = Path(__file__).parent / "fixtures" / "deps"


def _read(name: str) -> str:
    return (FIX / name).read_text()


def test_requirements_pinned_unpinned_and_skipped():
    res = parse_requirements(_read("requirements.txt"), "requirements.txt")
    got = [(d.name, d.version, d.line) for d in res.dependencies]
    assert got == [
        ("requests", "2.19.0", 2),
        ("django-rest-framework", "3.9.0", 3),  # PEP 503 name, marker dropped
        ("flask", "2.2.0", 4),  # extras + continuation + --hash on next line
        ("numpy", None, 6),
        ("pandas", None, 7),
        ("urllib3", None, 8),  # ==1.* is a wildcard, not a pin
    ]
    assert all(d.ecosystem == "PyPI" for d in res.dependencies)
    numpy = res.dependencies[3]
    assert not numpy.pinned and numpy.spec == ">=1.20"


def test_requirements_triple_equals_and_inline_hash():
    # like pip, "#" only starts a comment after whitespace: "d==4.0#x" is not "4.0"
    text = "a===1.0\nb==2.0 --hash=sha256:abc\nc==3.0  # comment\nd==4.0#x\n"
    deps = parse_requirements(text, "r.txt").dependencies
    assert [(d.name, d.version) for d in deps] == [
        ("a", "1.0"),
        ("b", "2.0"),
        ("c", "3.0"),
        ("d", None),
    ]


def test_trailing_continuation_without_newline():
    deps = parse_requirements("x==1.0 \\", "r.txt").dependencies
    assert [(d.name, d.version) for d in deps] == [("x", "1.0")]


def test_package_lock_v3():
    res = parse_package_lock(_read("package-lock.json"), "package-lock.json")
    got = [(d.name, d.version, d.dev, d.line) for d in res.dependencies]
    assert got == [
        ("lodash", "4.17.15", False, 14),
        ("@babel/core", "7.12.0", True, 19),
        ("semver", "5.7.1", True, 23),  # nested node_modules -> last segment
    ]
    assert all(d.ecosystem == "npm" for d in res.dependencies)


def test_package_lock_v1_is_reported_not_parsed():
    res = parse_package_lock(_read("package-lock-v1.json"), "package-lock.json")
    assert res.dependencies == []
    assert "lockfileVersion 1" in res.notes[0]


def test_package_lock_invalid_json():
    with pytest.raises(ParseError, match="invalid JSON"):
        parse_package_lock("{not json", "package-lock.json")


def test_poetry_lock():
    res = parse_poetry_lock(_read("poetry.lock"), "poetry.lock")
    got = [(d.name, d.version, d.dev, d.line) for d in res.dependencies]
    assert got == [("jinja2", "2.10", False, 4), ("pytest", "7.0.0", True, 11)]


def test_poetry_lock_invalid():
    with pytest.raises(ParseError, match="invalid TOML"):
        parse_poetry_lock("[[package]\n", "poetry.lock")


@pytest.mark.parametrize(
    ("path", "fn"),
    [
        ("requirements.txt", parse_requirements),
        ("requirements-dev.txt", parse_requirements),
        ("requirements/prod.txt", parse_requirements),
        ("web/package-lock.json", parse_package_lock),
        ("poetry.lock", parse_poetry_lock),
        ("package.json", None),
        ("notes.txt", None),
        ("Pipfile.lock", None),
    ],
)
def test_parser_dispatch(path, fn):
    assert parser_for(path) is fn


def test_normalize():
    assert normalize_pypi("Django_REST.framework") == "django-rest-framework"
