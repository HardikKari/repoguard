"""Shannon entropy helpers.

Entropy measures how unpredictable a string is, in bits per character:

    H = -sum(p(c) * log2(p(c)))  over each distinct character c

``"aaaa"`` scores 0, ``"abab"`` scores 1, and a random base64 string of 40
characters scores close to 5. The theoretical maximum depends on the alphabet:
log2(16) = 4 bits for hex and log2(64) = 6 bits for base64. Because of that,
one threshold for every string would be wrong: a perfectly random hex token
would look "low entropy" next to a base64 one. So the threshold is chosen by
the character set the candidate actually uses.

Entropy is also capped by length (a string of n characters has at most log2(n)
bits per char), which is why rules pair an entropy threshold with a minimum
length.
"""

from __future__ import annotations

import math
import string
from collections import Counter

HEX_CHARS = frozenset(string.hexdigits)
BASE64_CHARS = frozenset(string.ascii_letters + string.digits + "+/=_-")

# Defaults tuned on the benchmark corpus; individual rules can override them.
DEFAULT_HEX_THRESHOLD = 3.0
DEFAULT_BASE64_THRESHOLD = 4.0


def shannon_entropy(data: str) -> float:
    """Shannon entropy of ``data`` in bits per character (0.0 for empty)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def charset(data: str) -> str:
    """Classify a candidate as ``"hex"``, ``"base64"`` or ``"other"``."""
    chars = set(data)
    if chars <= HEX_CHARS:
        return "hex"
    if chars <= BASE64_CHARS:
        return "base64"
    return "other"


def threshold_for(
    data: str, base64_min: float | None = None, hex_min: float | None = None
) -> float:
    """Pick the entropy threshold that applies to ``data``'s character set."""
    b64 = DEFAULT_BASE64_THRESHOLD if base64_min is None else base64_min
    hx = DEFAULT_HEX_THRESHOLD if hex_min is None else hex_min
    return hx if charset(data) == "hex" else b64


def is_high_entropy(
    data: str, base64_min: float | None = None, hex_min: float | None = None
) -> bool:
    return shannon_entropy(data) >= threshold_for(data, base64_min, hex_min)
