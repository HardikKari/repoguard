"""ReDoS guard: every rule must finish quickly on hostile 100 KB inputs.

A regex is vulnerable to catastrophic backtracking when the engine has
exponentially (or polynomially) many ways to split the same input, e.g.
``(a+)+$`` or ``\\w+\\d+\\w+x``. Our rules avoid that by design (bounded
quantifiers, disjoint adjacent classes), and this test proves it empirically:
for each rule we build inputs out of the rule's own keywords and the
characters its quantifiers accept, which is exactly where backtracking would
blow up, and assert that a full scan stays under a time budget.
"""

from __future__ import annotations

import time

import pytest

from repoguard.secrets.engine import SecretEngine, load_rules

SIZE = 100_000
BUDGET_SECONDS = 2.0  # generous for slow CI runners; typical is < 0.1 s
RULES = load_rules()


def adversarial_inputs(keywords: tuple[str, ...]) -> list[str]:
    seeds = list(keywords) or ["a"]
    out = ["a" * SIZE, "A" * SIZE, "-" * SIZE, " " * SIZE, "=" * SIZE, "0" * SIZE]
    for kw in seeds:
        for case in (kw, kw.upper()):
            out.append((case * (SIZE // max(len(case), 1) + 1))[:SIZE])  # keyword repeated
            out.append((case + "=" + "A" * SIZE)[:SIZE])  # keyword then long run
            out.append(((case + "=" + "a1" * 20 + " ") * SIZE)[:SIZE])
            out.append((case + "-" * 30 + "0" * SIZE)[:SIZE])
    # PEM-style: many BEGIN headers without an END
    out.append(("-----BEGIN RSA PRIVATE KEY-----\n" + "A" * 70 + "\n") * (SIZE // 100))
    out.append("eyJ" + "a" * 2000 + "." * 1 + ("eyJ" + "b" * 50 + ".") * (SIZE // 60))
    out.append(("postgres://" + "u" * 60 + ":" + "p" * 120) * (SIZE // 200))
    return out


@pytest.mark.parametrize("rule", RULES, ids=[r.id for r in RULES])
def test_rule_is_redos_safe(rule):
    engine = SecretEngine([rule])
    for text in adversarial_inputs(rule.keywords):
        start = time.perf_counter()
        engine.candidates(text)
        elapsed = time.perf_counter() - start
        assert elapsed < BUDGET_SECONDS, (
            f"{rule.id} took {elapsed:.2f}s on a {len(text)}-byte adversarial input"
        )


def test_all_rules_together_on_large_random_text():
    import random
    import string

    rng = random.Random(1)
    text = "".join(rng.choice(string.printable) for _ in range(SIZE))
    start = time.perf_counter()
    SecretEngine(RULES).scan_text(text, "big.txt")
    assert time.perf_counter() - start < BUDGET_SECONDS
