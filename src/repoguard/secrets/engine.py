"""Secret matching engine: keyword prefilter -> regex -> entropy/placeholder checks.

Pipeline for one blob of text (a file, or the added lines of one diff):

1. **Keyword prefilter.** Lower-case the text once and skip every rule whose
   keywords do not appear. Substring search is far cheaper than a regex, and
   most files contain none of the keywords, so most regexes never run.
2. **Regex.** Run the rule's regex over the whole text with ``finditer``.
   Whole-text matching (not line-by-line) is what lets multi-line secrets such
   as PEM private keys match. Line/column numbers are recovered from the match
   offset with a binary search over newline positions.
3. **Validation.** Optional entropy threshold (charset-aware, see entropy.py)
   and placeholder filter remove near-misses like ``sk-xxxxxxxx`` or
   ``password = "changeme"``.
4. **Suppression.** Generic matches that overlap a specific rule are dropped,
   then the caller's allowlist hook gets a final say.
5. **Redaction.** The raw secret is turned into a redacted string and a
   fingerprint and is never stored on the ``Finding``.
"""

from __future__ import annotations

import bisect
import re
import tomllib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from repoguard.models import Finding, Severity, fingerprint, redact
from repoguard.secrets.entropy import DEFAULT_HEX_THRESHOLD, shannon_entropy, threshold_for


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    description: str
    severity: Severity
    regex: re.Pattern[str]
    keywords: tuple[str, ...] = ()
    entropy_min: float | None = None
    entropy_min_hex: float | None = None
    placeholder_check: bool = False
    generic: bool = False

    def secret_from(self, m: re.Match[str]) -> tuple[str, int]:
        """Return (secret text, start offset) for a match."""
        if "secret" in self.regex.groupindex and m.group("secret") is not None:
            return m.group("secret"), m.start("secret")
        return m.group(0), m.start()


def _builtin_rules_text() -> str:
    return resources.files("repoguard.secrets").joinpath("rules.toml").read_text("utf-8")


def load_rules(path: str | Path | None = None) -> list[Rule]:
    """Load and compile rules from ``path`` (defaults to the bundled rules.toml)."""
    text = Path(path).read_text("utf-8") if path else _builtin_rules_text()
    data = tomllib.loads(text)
    rules: list[Rule] = []
    seen: set[str] = set()
    for raw in data.get("rules", []):
        rid = raw["id"]
        if rid in seen:
            raise ValueError(f"duplicate rule id: {rid}")
        seen.add(rid)
        try:
            pattern = re.compile(raw["regex"])
        except re.error as exc:
            raise ValueError(f"rule {rid}: invalid regex: {exc}") from exc
        emin = raw.get("entropy_min")
        rules.append(
            Rule(
                id=rid,
                name=raw["name"],
                description=raw.get("description", raw["name"]),
                severity=Severity.parse(raw["severity"]),
                regex=pattern,
                keywords=tuple(k.lower() for k in raw.get("keywords", [])),
                entropy_min=emin,
                entropy_min_hex=raw.get(
                    "entropy_min_hex", DEFAULT_HEX_THRESHOLD if emin is not None else None
                ),
                placeholder_check=bool(raw.get("placeholder_check", False)),
                generic=bool(raw.get("generic", False)),
            )
        )
    return rules


# --- placeholder / near-miss filtering --------------------------------------

_PLACEHOLDER = re.compile(
    r"(?i)(?:your[_\-]|my[_\-]|example|placeholder|changeme|change[_\-]me|dummy|sample"
    r"|redacted|replace[_\-]?me|insert[_\-]|fixme|todo|x{5,}|\*{3,}|\.{3}"
    r"|<[^>]{0,64}>|\$\{|\$\(|\{\{|%\(|%s\b)"
)
_TRIVIAL = re.compile(
    r"(?i)(?:password|passwd|pass|secret|token|test|testing|null|none|nil|true|false"
    r"|admin|root|guest|user|default|empty|string|value)\d{0,4}"
)
# Identifiers and attribute paths: SOME_CONSTANT, user_profile_cache_v2,
# settings.API_KEY. Words and separators use disjoint classes (ReDoS-safe).
# Real random secrets are mixed-case, so single-case word lists are skipped.
_IDENTIFIER = re.compile(
    r"[a-z][a-z0-9]{0,64}(?:[_\-.][a-z0-9]{1,64}){0,16}"
    r"|[A-Z][A-Z0-9]{0,64}(?:[_\-.][A-Z0-9]{1,64}){0,16}"
    r"|[A-Za-z_]{1,64}(?:\.[A-Za-z_]{1,64}){1,8}"
)
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _is_identifier(value: str) -> bool:
    if not _IDENTIFIER.fullmatch(value):
        return False
    # an all-lowercase run with digits but no separators may be a hex secret
    return not value.isalnum() or value.isalpha()


def looks_like_placeholder(value: str) -> bool:
    return bool(
        _PLACEHOLDER.search(value)
        or _TRIVIAL.fullmatch(value)
        or _UUID.fullmatch(value)
        or _is_identifier(value)
    )


# --- engine -------------------------------------------------------------------

# allow(rule, raw_secret, path, line_text) -> True to suppress the match.
AllowHook = Callable[[Rule, str, str, str], bool]


@dataclass
class _Candidate:
    rule: Rule
    secret: str
    start: int
    end: int


class SecretEngine:
    def __init__(self, rules: Sequence[Rule] | None = None, allow: AllowHook | None = None):
        self.rules = list(rules) if rules is not None else load_rules()
        self.allow = allow

    def _validate(self, rule: Rule, secret: str) -> bool:
        if rule.entropy_min is not None:
            limit = threshold_for(secret, rule.entropy_min, rule.entropy_min_hex)
            if shannon_entropy(secret) < limit:
                return False
        return not (rule.placeholder_check and looks_like_placeholder(secret))

    def candidates(self, text: str) -> list[_Candidate]:
        lowered = text.lower()
        found: list[_Candidate] = []
        for rule in self.rules:
            if rule.keywords and not any(k in lowered for k in rule.keywords):
                continue  # prefilter: regex never runs
            for m in rule.regex.finditer(text):
                secret, start = rule.secret_from(m)
                if secret and self._validate(rule, secret):
                    found.append(_Candidate(rule, secret, start, start + len(secret)))
        specific = [c for c in found if not c.rule.generic]
        return [
            c
            for c in found
            if not c.rule.generic or not any(s.start < c.end and c.start < s.end for s in specific)
        ]

    def scan_text(
        self,
        text: str,
        path: str,
        *,
        line_numbers: Sequence[int] | None = None,
        commit: str | None = None,
        author_date: str | None = None,
    ) -> list[Finding]:
        """Scan ``text`` and return findings.

        ``line_numbers`` maps the i-th line of ``text`` (0-based) to its real
        line number. History scanning uses it because the text it passes in is
        only the *added* lines of a diff, which are not contiguous in the file.
        """
        cands = self.candidates(text)
        if not cands:
            return []
        newlines = [m.start() for m in re.finditer("\n", text)]
        lines = text.split("\n")
        findings: list[Finding] = []
        for cand in cands:
            idx = bisect.bisect_left(newlines, cand.start)  # 0-based line index
            line_start = newlines[idx - 1] + 1 if idx > 0 else 0
            column = cand.start - line_start + 1
            line_text = lines[idx] if idx < len(lines) else ""
            if self.allow and self.allow(cand.rule, cand.secret, path, line_text):
                continue
            line_no = line_numbers[idx] if line_numbers is not None else idx + 1
            findings.append(
                Finding(
                    rule_id=cand.rule.id,
                    rule_name=cand.rule.name,
                    severity=cand.rule.severity,
                    file=path,
                    line=line_no,
                    column=column,
                    redacted=redact(cand.secret),
                    fingerprint=fingerprint(cand.rule.id, path, cand.secret),
                    message=f"{cand.rule.name} detected",
                    commit=commit,
                    author_date=author_date,
                )
            )
        return findings
