import math

import pytest

from repoguard.secrets.entropy import (
    DEFAULT_BASE64_THRESHOLD,
    DEFAULT_HEX_THRESHOLD,
    charset,
    is_high_entropy,
    shannon_entropy,
    threshold_for,
)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", 0.0),
        ("aaaa", 0.0),
        ("abab", 1.0),
        ("abcd", 2.0),
        ("0123456789abcdef", 4.0),
        ("ab" * 50 + "cd" * 50, 2.0),
    ],
)
def test_known_values(text, expected):
    assert math.isclose(shannon_entropy(text), expected, abs_tol=1e-9)


def test_entropy_capped_by_length():
    s = "abcdefghij"
    assert math.isclose(shannon_entropy(s), math.log2(len(s)))


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("deadbeef0123", "hex"),
        ("DEADBEEF", "hex"),
        ("aGVsbG8gd29ybGQ=", "base64"),
        ("abc_def-ghi", "base64"),
        ("has space", "other"),
        ("p@ss!", "other"),
    ],
)
def test_charset(text, kind):
    assert charset(text) == kind


def test_threshold_depends_on_charset():
    assert threshold_for("deadbeef") == DEFAULT_HEX_THRESHOLD
    assert threshold_for("Zm9vYmFy") == DEFAULT_BASE64_THRESHOLD
    assert threshold_for("deadbeef", hex_min=2.0) == 2.0
    assert threshold_for("Zm9vYmFy", base64_min=3.3) == 3.3


def test_random_hex_passes_hex_threshold_but_not_base64_one():
    hexstr = "8f3a9c0d1e2b4f5a6c7d8e9f0a1b2c3d"
    h = shannon_entropy(hexstr)
    assert DEFAULT_HEX_THRESHOLD <= h < DEFAULT_BASE64_THRESHOLD
    assert is_high_entropy(hexstr)


def test_low_entropy_rejected():
    assert not is_high_entropy("aaaaaaaaaaaaaaaaaaaa")
    assert not is_high_entropy("passwordpassword")
