from __future__ import annotations

import pytest
from fixtures.cases import AWS_DOC_KEY_ID, CASES, P, pem, rand

from repoguard.models import Severity, fingerprint, redact
from repoguard.secrets.engine import SecretEngine, load_rules, looks_like_placeholder

RULES = load_rules()
RULE_IDS = [r.id for r in RULES]
ENGINE = SecretEngine(RULES)

POSITIVES = [(rid, i, t) for rid, c in CASES.items() for i, t in enumerate(c["positive"])]
DECOYS = [(rid, i, t) for rid, c in CASES.items() for i, t in enumerate(c["decoy"])]


def test_at_least_twelve_rules():
    assert len(RULES) >= 12


def test_every_rule_has_positive_and_decoy_cases():
    for rid in RULE_IDS:
        assert rid in CASES, f"no fixture cases for rule {rid}"
        assert CASES[rid]["positive"], f"{rid}: no true-positive case"
        assert CASES[rid]["decoy"], f"{rid}: no decoy case"
    assert set(CASES) <= set(RULE_IDS), "cases reference unknown rules"


@pytest.mark.parametrize(
    ("rule_id", "idx", "text"), POSITIVES, ids=[f"{r}-{i}" for r, i, _ in POSITIVES]
)
def test_true_positive(rule_id, idx, text):
    found = {f.rule_id for f in ENGINE.scan_text(text, "sample.txt")}
    assert rule_id in found, f"{rule_id} missed case {idx}; got {found}"


@pytest.mark.parametrize(("rule_id", "idx", "text"), DECOYS, ids=[f"{r}-{i}" for r, i, _ in DECOYS])
def test_decoy_not_flagged(rule_id, idx, text):
    findings = ENGINE.scan_text(text, "sample.txt")
    assert findings == [], f"decoy {rule_id}[{idx}] flagged by {[f.rule_id for f in findings]}"


def test_finding_never_contains_raw_secret():
    secret = P("ghp", "_", rand("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP0123456789", 36))
    (f,) = ENGINE.scan_text(f"token: {secret}", "a.py")
    assert secret not in repr(f)
    assert secret not in str(f.to_dict())
    assert f.redacted == secret[:4] + "****" + secret[-2:]


def test_line_and_column_are_one_based():
    text = "first line\nsecond line\n    key_id = " + AWS_DOC_KEY_ID + "\n"
    (f,) = ENGINE.scan_text(text, "conf.py")
    assert (f.line, f.column) == (3, 14)
    assert f.severity is Severity.HIGH
    assert f.source == "working-tree"


def test_multiline_private_key_reports_header_line():
    text = "# config\n\n" + pem("RSA") + "\n"
    (f,) = ENGINE.scan_text(text, "id_rsa")
    assert f.rule_id == "private-key"
    assert f.line == 3 and f.column == 1


def test_generic_suppressed_when_specific_rule_overlaps():
    secret = P("ghp", "_", rand("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789", 36))
    findings = ENGINE.scan_text(f'github_token = "{secret}"', "a.py")
    assert [f.rule_id for f in findings] == ["github-pat"]


def test_fingerprint_stable_and_scoped_to_file_and_rule():
    a = fingerprint("r", "a.py", "s3cr3t")
    assert a == fingerprint("r", "a.py", "s3cr3t")
    assert a != fingerprint("r", "b.py", "s3cr3t")
    assert a != fingerprint("q", "a.py", "s3cr3t")
    assert fingerprint("ab", "c", "d") != fingerprint("a", "bc", "d")
    assert len(a) == 64


def test_same_secret_twice_gives_same_fingerprint():
    text = f"a = {AWS_DOC_KEY_ID}\nb = {AWS_DOC_KEY_ID}\n"
    f1, f2 = ENGINE.scan_text(text, "x.cfg")
    assert f1.fingerprint == f2.fingerprint
    assert (f1.line, f2.line) == (1, 2)


def test_redact_short_values_fully_masked():
    assert redact("abc") == "****"
    assert redact("abcdefghij") == "abcd****ij"


def test_keyword_prefilter_skips_regex(monkeypatch):
    calls = []
    rule = next(r for r in RULES if r.id == "github-pat")

    class Spy:
        groupindex = rule.regex.groupindex

        def finditer(self, text):
            calls.append(text)
            return rule.regex.finditer(text)

    spy_rule = type(rule)(**{**rule.__dict__, "regex": Spy()})
    SecretEngine([spy_rule]).scan_text("nothing to see here", "x")
    assert calls == []
    SecretEngine([spy_rule]).scan_text("ghp_ appears", "x")
    assert len(calls) == 1


def test_allow_hook_suppresses():
    eng = SecretEngine(RULES, allow=lambda rule, secret, path, line: path.startswith("tests/"))
    assert eng.scan_text(f"k = {AWS_DOC_KEY_ID}", "tests/x.py") == []
    assert len(eng.scan_text(f"k = {AWS_DOC_KEY_ID}", "src/x.py")) == 1


def test_line_numbers_mapping_for_diff_text():
    text = f"x = 1\nk = {AWS_DOC_KEY_ID}"
    (f,) = ENGINE.scan_text(
        text, "a.py", line_numbers=[10, 42], commit="abc123", author_date="2026-01-01T00:00:00Z"
    )
    assert f.line == 42 and f.commit == "abc123" and f.source == "history"


@pytest.mark.parametrize(
    "value",
    [
        "your-api-key-here",
        "${TOKEN}",
        "<password>",
        "changeme",
        "SOME_CONSTANT_NAME",
        "settings.API_KEY",
        "xxxxxxxxxxxx",
    ],
)
def test_placeholders(value):
    assert looks_like_placeholder(value)


@pytest.mark.parametrize("value", ["8f3a9c0d1e2b4f5a6c7d8e9f0a1b2c3d", "Zx9Qm2Lp7Rt4Vw8Ny3Kb"])
def test_not_placeholders(value):
    assert not looks_like_placeholder(value)


def test_load_rules_rejects_bad_files(tmp_path):
    bad = tmp_path / "rules.toml"
    bad.write_text('[[rules]]\nid="x"\nname="x"\nseverity="high"\nregex="("\n')
    with pytest.raises(ValueError, match="invalid regex"):
        load_rules(bad)
    dup = tmp_path / "dup.toml"
    dup.write_text('[[rules]]\nid="x"\nname="x"\nseverity="high"\nregex="a"\n' * 2)
    with pytest.raises(ValueError, match="duplicate"):
        load_rules(dup)
    sev = tmp_path / "sev.toml"
    sev.write_text('[[rules]]\nid="x"\nname="x"\nseverity="urgent"\nregex="a"\n')
    with pytest.raises(ValueError, match="unknown severity"):
        load_rules(sev)


def test_severity_ordering():
    assert Severity.CRITICAL > Severity.HIGH > Severity.MEDIUM > Severity.LOW > Severity.INFO
    assert Severity.parse(" High ") is Severity.HIGH
    assert Severity.LOW <= Severity.LOW
