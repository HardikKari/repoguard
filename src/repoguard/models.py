"""Core data types shared by the scanners and the reporters.

Design note: a ``Finding`` never holds the raw secret. The engine computes the
redacted form and the fingerprint while the raw value is still in a local
variable, then drops it. That way no reporter, log line or ``repr()`` can leak
a full credential by accident.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """Ordered severity levels. ``info`` is used for advisory findings
    (e.g. an unpinned dependency) that should normally not fail a build."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANK[self]

    def __ge__(self, other: object) -> bool:  # type: ignore[override]
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:  # type: ignore[override]
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:  # type: ignore[override]
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:  # type: ignore[override]
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls(value.strip().lower())
        except ValueError as exc:
            allowed = ", ".join(s.value for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {allowed})") from exc


_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

# Secrets shorter than this are fully masked: showing 6 of 8 characters
# would effectively disclose the value.
_MIN_LEN_FOR_PARTIAL = 10


def redact(secret: str) -> str:
    """Return ``first 4 chars + '****' + last 2 chars``.

    Very short values are replaced by ``****`` entirely.
    """
    if len(secret) < _MIN_LEN_FOR_PARTIAL:
        return "****"
    return f"{secret[:4]}****{secret[-2:]}"


def fingerprint(rule_id: str, path: str, secret: str) -> str:
    """SHA-256 of rule id + file path + raw secret.

    A NUL separator prevents ambiguity (``"a" + "bc"`` vs ``"ab" + "c"``).
    The same secret in the same file gets the same fingerprint whether it is
    found in the working tree or in history, which lets us de-duplicate and
    lets users allowlist a finding without ever writing the secret down.
    """
    h = hashlib.sha256()
    for part in (rule_id, path, secret):
        h.update(part.encode("utf-8", "surrogatepass"))
        h.update(b"\x00")
    return h.hexdigest()


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: Severity
    file: str
    line: int
    column: int
    redacted: str
    fingerprint: str
    kind: str = "secret"  # "secret" | "dependency"
    message: str = ""
    commit: str | None = None
    author_date: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def source(self) -> str:
        return "history" if self.commit else "working-tree"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["source"] = self.source
        return d
