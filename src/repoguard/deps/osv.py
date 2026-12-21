"""OSV.dev client: batched lookups, vulnerability details, retries and a disk cache.

Flow:
1. ``POST /v1/querybatch`` with up to 1000 ``{package, version}`` queries.
   The response lists only vulnerability IDs per query.
2. ``GET /v1/vulns/{id}`` once per distinct ID for summary, severity, aliases
   and fixed versions.

Privacy: the only data that leaves the machine is the package name, version
and ecosystem (see ``_query_body``). File contents, paths and secrets are
never sent; secret scanning is fully offline.

Reliability: every request has a (connect, read) timeout. Connection errors,
timeouts, HTTP 429 and 5xx are retried with exponential backoff (honouring a
numeric ``Retry-After``). Other 4xx are not retried, since repeating a bad
request cannot succeed.

Cache: responses are stored as JSON under ``~/.cache/repoguard/`` (or
``$REPOGUARD_CACHE_DIR``) for 24 hours, written atomically (temp file +
``os.replace``) so a crash never leaves a half-written entry. ``use_cache=False``
(``--no-cache``) bypasses reads but still refreshes the cache.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import tempfile
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import requests

from repoguard.models import Severity

OSV_API = "https://api.osv.dev/v1"
BATCH_LIMIT = 1000
DEFAULT_TIMEOUT = (5.0, 30.0)  # (connect, read) seconds
CACHE_TTL = 24 * 3600
RETRY_STATUS = {429, 500, 502, 503, 504}


class OSVError(RuntimeError):
    pass


def default_cache_dir() -> Path:
    env = os.environ.get("REPOGUARD_CACHE_DIR")
    return Path(env) if env else Path.home() / ".cache" / "repoguard"


# --- CVSS v3 base score ------------------------------------------------------

_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    """CVSS v3.1 Roundup: smallest one-decimal number >= x, float-safe."""
    i = round(x * 100_000)
    return i / 100_000.0 if i % 10_000 == 0 else (math.floor(i / 10_000) + 1) / 10.0


def cvss3_base_score(vector: str) -> float:
    """Compute the CVSS v3.0/v3.1 base score from a vector string.

    OSV gives the vector (``CVSS:3.1/AV:N/AC:L/...``), not the number, so we
    implement the formula from the CVSS v3.1 specification, section 7.
    """
    parts = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    try:
        scope_changed = parts["S"] == "C"
        av, ac, ui = _W["AV"][parts["AV"]], _W["AC"][parts["AC"]], _W["UI"][parts["UI"]]
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[
            parts["PR"]
        ]
        c, i, a = (_W["CIA"][parts[k]] for k in ("C", "I", "A"))
    except KeyError as exc:
        raise ValueError(f"incomplete CVSS v3 vector: {vector}") from exc
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope_changed:  # noqa: SIM108 - mirrors the two formulas in the spec
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    total = impact + exploitability
    return _roundup(min(1.08 * total if scope_changed else total, 10.0))


def severity_from_score(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


_DB_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "moderate": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
}


def _cvss_scores(entries: Iterable[dict[str, Any]]) -> list[float]:
    scores: list[float] = []
    for e in entries or []:
        score = str(e.get("score", ""))
        try:
            scores.append(float(score))  # some sources give a plain number
            continue
        except ValueError:
            pass
        if e.get("type") == "CVSS_V3" or score.startswith("CVSS:3"):
            try:
                scores.append(cvss3_base_score(score))
            except ValueError:
                continue
        # CVSS v4 / v2 vectors are not scored here; we fall through to the
        # database-specific rating instead.
    return scores


def map_severity(vuln: dict[str, Any]) -> tuple[Severity, str]:
    """Severity and where it came from: CVSS -> database rating -> medium."""
    scores = _cvss_scores(vuln.get("severity", []))
    for aff in vuln.get("affected", []):
        scores += _cvss_scores(aff.get("severity", []))
    if scores:
        best = max(scores)
        return severity_from_score(best), f"CVSS {best:.1f}"
    candidates = [vuln.get("database_specific", {})]
    for aff in vuln.get("affected", []):
        candidates += [aff.get("database_specific", {}), aff.get("ecosystem_specific", {})]
    for c in candidates:
        raw = c.get("severity") if isinstance(c, dict) else None
        if isinstance(raw, str) and raw.lower() in _DB_SEVERITY:
            return _DB_SEVERITY[raw.lower()], f"database severity {raw.upper()}"
    return Severity.MEDIUM, "default (no severity data)"


def fixed_versions(vuln: dict[str, Any], name: str, ecosystem: str) -> list[str]:
    out: list[str] = []
    for aff in vuln.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("ecosystem") != ecosystem:
            continue
        if pkg.get("name", "").lower().replace("_", "-") != name.lower().replace("_", "-"):
            continue
        for rng in aff.get("ranges", []):
            if rng.get("type") == "GIT":
                continue  # GIT ranges give fix *commit hashes*, not installable versions
            for ev in rng.get("events", []):
                if "fixed" in ev and ev["fixed"] not in out:
                    out.append(ev["fixed"])
    return out


# --- cache ---------------------------------------------------------------------


class DiskCache:
    def __init__(self, directory: Path, ttl: int = CACHE_TTL, clock=time.time):
        self.dir = directory
        self.ttl = ttl
        self.clock = clock

    def _path(self, key: str) -> Path:
        return self.dir / (hashlib.sha256(key.encode()).hexdigest() + ".json")

    def get(self, key: str) -> Any | None:
        try:
            entry = json.loads(self._path(key).read_text("utf-8"))
        except (OSError, ValueError):
            return None
        if self.clock() - entry.get("fetched_at", 0) > self.ttl:
            return None
        return entry.get("data")

    def set(self, key: str, data: Any) -> None:
        try:
            self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd, tmp = tempfile.mkstemp(dir=self.dir, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"key": key, "fetched_at": self.clock(), "data": data}, fh)
            os.replace(tmp, self._path(key))
        except OSError:
            pass  # a cache that cannot be written must never fail the scan


# --- client ----------------------------------------------------------------------


@dataclass
class OSVStats:
    queried: int = 0
    cache_hits: int = 0
    requests: int = 0
    retries: int = 0


@dataclass
class VulnMatch:
    vuln_id: str
    summary: str
    severity: Severity
    severity_source: str
    aliases: list[str] = field(default_factory=list)
    fixed: list[str] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"https://osv.dev/vulnerability/{self.vuln_id}"


Package = tuple[str, str, str]  # (ecosystem, name, version)


def _id_rank(vuln_id: str) -> tuple[int, str]:
    """Preferred representative: GHSA (best metadata), then others, then CVE."""
    order = 0 if vuln_id.startswith("GHSA-") else 2 if vuln_id.startswith("CVE-") else 1
    return order, vuln_id


def merge_aliases(matches: list[VulnMatch]) -> list[VulnMatch]:
    """Merge records describing the same flaw.

    Databases overlap: one bug in ``requests`` appears as GHSA-j8r2-...,
    PYSEC-2023-74 and CVE-2023-32681, linked through ``aliases``. Reporting
    each would triple-count one problem. Records whose id/alias sets
    intersect are grouped (union-find); the group keeps the highest severity,
    the union of fixed versions and aliases, and a GHSA id when available.
    """
    parent = list(range(len(matches)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[str, int] = {}
    for i, m in enumerate(matches):
        for ident in {m.vuln_id, *m.aliases}:
            if ident in owner:
                parent[find(i)] = find(owner[ident])
            else:
                owner[ident] = i
    groups: dict[int, list[VulnMatch]] = {}
    for i, m in enumerate(matches):
        groups.setdefault(find(i), []).append(m)

    merged: list[VulnMatch] = []
    for members in groups.values():
        rep = min(members, key=lambda m: _id_rank(m.vuln_id))
        worst = max(members, key=lambda m: m.severity.rank)
        ids = {m.vuln_id for m in members} | {a for m in members for a in m.aliases}
        fixed = list(dict.fromkeys(f for m in members for f in m.fixed))
        merged.append(
            VulnMatch(
                vuln_id=rep.vuln_id,
                summary=rep.summary or worst.summary,
                severity=worst.severity,
                severity_source=worst.severity_source,
                aliases=sorted(ids - {rep.vuln_id}),
                fixed=fixed,
            )
        )
    return merged


class OSVClient:
    def __init__(
        self,
        session: requests.Session | None = None,
        *,
        base_url: str = OSV_API,
        timeout: tuple[float, float] = DEFAULT_TIMEOUT,
        cache_dir: Path | None = None,
        use_cache: bool = True,
        max_retries: int = 3,
        backoff: float = 0.5,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", "repoguard (+https://osv.dev)")
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self.cache = DiskCache(cache_dir or default_cache_dir())
        self.use_cache = use_cache
        self.max_retries = max_retries
        self.backoff = backoff
        self.sleep = sleep
        self.stats = OSVStats()

    # -- HTTP with retry --
    def _request(self, method: str, url: str, **kw: Any) -> Any:
        last: Exception | None = None
        for attempt in range(self.max_retries + 1):
            if attempt:
                self.stats.retries += 1
            try:
                self.stats.requests += 1
                resp = self.session.request(method, url, timeout=self.timeout, **kw)
            except (requests.ConnectionError, requests.Timeout) as exc:
                last = exc
                delay = self.backoff * 2**attempt
            else:
                if resp.status_code == 200:
                    try:
                        return resp.json()
                    except ValueError as exc:
                        raise OSVError(f"OSV returned invalid JSON for {url}") from exc
                if resp.status_code not in RETRY_STATUS:
                    raise OSVError(f"OSV {method} {url} failed: HTTP {resp.status_code}")
                last = OSVError(f"HTTP {resp.status_code}")
                retry_after = resp.headers.get("Retry-After", "")
                delay = float(retry_after) if retry_after.isdigit() else self.backoff * 2**attempt
            if attempt < self.max_retries:
                self.sleep(min(delay, 30.0))
        raise OSVError(f"OSV request failed after {self.max_retries + 1} attempts: {last}")

    @staticmethod
    def _query_body(pkg: Package, page_token: str | None = None) -> dict[str, Any]:
        eco, name, version = pkg
        q: dict[str, Any] = {"package": {"name": name, "ecosystem": eco}, "version": version}
        if page_token:
            q["page_token"] = page_token
        return q

    # -- step 1: which vuln IDs affect each package --
    def query_ids(self, packages: Iterable[Package]) -> dict[Package, list[str]]:
        result: dict[Package, list[str]] = {}
        todo: list[Package] = []
        for pkg in dict.fromkeys(packages):  # de-duplicate, keep order
            self.stats.queried += 1
            cached = self.cache.get(f"query:{pkg}") if self.use_cache else None
            if cached is not None:
                self.stats.cache_hits += 1
                result[pkg] = cached
            else:
                todo.append(pkg)
        pending = [(p, None) for p in todo]
        fetched: dict[Package, list[str]] = {p: [] for p in todo}
        while pending:
            batch, pending = pending[:BATCH_LIMIT], pending[BATCH_LIMIT:]
            body = {"queries": [self._query_body(p, tok) for p, tok in batch]}
            data = self._request("POST", f"{self.base}/querybatch", json=body)
            results = data.get("results", [])
            if len(results) != len(batch):
                raise OSVError("OSV querybatch returned a mismatched number of results")
            for (pkg, _), res in zip(batch, results, strict=True):
                fetched[pkg] += [v["id"] for v in res.get("vulns", []) if "id" in v]
                if res.get("next_page_token"):
                    pending.append((pkg, res["next_page_token"]))
        for pkg, ids in fetched.items():
            ids = list(dict.fromkeys(ids))
            self.cache.set(f"query:{pkg}", ids)
            result[pkg] = ids
        return result

    # -- step 2: details for one vulnerability --
    def get_vuln(self, vuln_id: str) -> dict[str, Any]:
        key = f"vuln:{vuln_id}"
        if self.use_cache and (cached := self.cache.get(key)) is not None:
            self.stats.cache_hits += 1
            return cached
        safe_id = requests.utils.quote(vuln_id, safe="")
        data = self._request("GET", f"{self.base}/vulns/{safe_id}")
        self.cache.set(key, data)
        return data

    def check(self, packages: Iterable[Package]) -> dict[Package, list[VulnMatch]]:
        ids_by_pkg = self.query_ids(packages)
        details: dict[str, dict[str, Any]] = {}
        out: dict[Package, list[VulnMatch]] = {}
        for pkg, ids in ids_by_pkg.items():
            eco, name, _ = pkg
            matches = []
            for vid in ids:
                if vid not in details:
                    details[vid] = self.get_vuln(vid)
                v = details[vid]
                sev, src = map_severity(v)
                matches.append(
                    VulnMatch(
                        vuln_id=vid,
                        summary=v.get("summary") or (v.get("details") or "")[:200],
                        severity=sev,
                        severity_source=src,
                        aliases=list(v.get("aliases", [])),
                        fixed=fixed_versions(v, name, eco),
                    )
                )
            out[pkg] = merge_aliases(matches)
        return out
