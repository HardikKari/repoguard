"""OSV client tests. The network is fully mocked with requests-mock, and
conftest.py blocks real sockets, so these tests never reach api.osv.dev."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import requests
from typer.testing import CliRunner

from repoguard.cli import app
from repoguard.config import Allowlist, Config
from repoguard.deps.osv import (
    OSV_API,
    DiskCache,
    OSVClient,
    OSVError,
    VulnMatch,
    cvss3_base_score,
    fixed_versions,
    map_severity,
    merge_aliases,
)
from repoguard.models import Severity
from repoguard.scanner import ScanOptions, run_scan

FIX = Path(__file__).parent / "fixtures" / "deps"
BATCH = f"{OSV_API}/querybatch"

VULN_REQUESTS = {
    "id": "GHSA-j8r2-6x86-q33q",
    "summary": "Unintended leak of Proxy-Authorization header in requests",
    "aliases": ["CVE-2023-32681"],
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N"}],
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "requests"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}]}
            ],
        }
    ],
}
VULN_LODASH = {
    "id": "GHSA-p6mc-m468-83gw",
    "summary": "Prototype Pollution in lodash",
    "aliases": ["CVE-2020-8203"],
    "database_specific": {"severity": "HIGH"},
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [
                {"type": "SEMVER", "events": [{"introduced": "3.7.0"}, {"fixed": "4.17.19"}]}
            ],
        }
    ],
}


def client(tmp_path, **kw) -> OSVClient:
    kw.setdefault("sleep", lambda s: None)
    return OSVClient(cache_dir=tmp_path / "cache", **kw)


# --- CVSS + severity mapping -------------------------------------------------


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N", 6.1),
        ("CVSS:3.0/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss3_scores_match_nvd_calculator(vector, score):
    assert cvss3_base_score(vector) == score


def test_cvss3_incomplete_vector():
    with pytest.raises(ValueError, match="incomplete"):
        cvss3_base_score("CVSS:3.1/AV:N")


def test_severity_from_cvss_beats_database_rating():
    v = {**VULN_REQUESTS, "database_specific": {"severity": "LOW"}}
    assert map_severity(v) == (Severity.MEDIUM, "CVSS 6.1")


def test_severity_takes_highest_cvss_and_numeric_scores():
    v = {
        "severity": [
            {"type": "CVSS_V3", "score": "9.1"},
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"},
        ]
    }
    assert map_severity(v)[0] is Severity.CRITICAL


def test_severity_falls_back_to_database_then_medium():
    assert map_severity(VULN_LODASH) == (Severity.HIGH, "database severity HIGH")
    moderate = {"affected": [{"database_specific": {"severity": "MODERATE"}}]}
    assert map_severity(moderate)[0] is Severity.MEDIUM
    low = {"affected": [{"ecosystem_specific": {"severity": "low"}}]}
    assert map_severity(low)[0] is Severity.LOW
    # CVSS v4 vectors are not scored -> no data -> default medium
    v4 = {"severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N"}]}
    assert map_severity(v4) == (Severity.MEDIUM, "default (no severity data)")
    broken = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}]}
    assert map_severity(broken)[0] is Severity.MEDIUM


def test_fixed_versions_ignore_git_commit_ranges():
    v = {
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "requests"},
                "ranges": [
                    {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "74ea7cf7a6a27a4e"}]},
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]},
                ],
            }
        ]
    }
    assert fixed_versions(v, "requests", "PyPI") == ["2.31.0"]


def test_fixed_versions_only_for_matching_package():
    assert fixed_versions(VULN_REQUESTS, "requests", "PyPI") == ["2.31.0"]
    assert fixed_versions(VULN_REQUESTS, "requests", "npm") == []
    assert fixed_versions(VULN_REQUESTS, "other", "PyPI") == []


# --- HTTP behaviour --------------------------------------------------------------


def test_batch_then_details_and_only_name_version_ecosystem_sent(tmp_path, requests_mock):
    requests_mock.post(
        BATCH, json={"results": [{"vulns": [{"id": "GHSA-j8r2-6x86-q33q", "modified": "x"}]}, {}]}
    )
    requests_mock.get(f"{OSV_API}/vulns/GHSA-j8r2-6x86-q33q", json=VULN_REQUESTS)
    c = client(tmp_path)
    out = c.check([("PyPI", "requests", "2.19.0"), ("PyPI", "safe", "1.0")])
    (m,) = out[("PyPI", "requests", "2.19.0")]
    assert m.vuln_id == "GHSA-j8r2-6x86-q33q" and m.fixed == ["2.31.0"]
    assert m.aliases == ["CVE-2023-32681"] and m.url.endswith("GHSA-j8r2-6x86-q33q")
    assert out[("PyPI", "safe", "1.0")] == []
    body = requests_mock.request_history[0].json()
    for q in body["queries"]:  # privacy: nothing but package coordinates leaves
        assert set(q) == {"package", "version"}
        assert set(q["package"]) == {"name", "ecosystem"}
    assert requests_mock.request_history[0].timeout == (5.0, 30.0)


def test_batches_split_at_1000(tmp_path, requests_mock):
    requests_mock.post(
        BATCH,
        [
            {"json": {"results": [{}] * 1000}},
            {"json": {"results": [{}] * 500}},
        ],
    )
    pkgs = [("npm", f"p{i}", "1.0.0") for i in range(1500)]
    client(tmp_path).query_ids(pkgs)
    sizes = [len(r.json()["queries"]) for r in requests_mock.request_history]
    assert sizes == [1000, 500]


def test_pagination_follows_next_page_token(tmp_path, requests_mock):
    requests_mock.post(
        BATCH,
        [
            {"json": {"results": [{"vulns": [{"id": "A"}], "next_page_token": "tok"}]}},
            {"json": {"results": [{"vulns": [{"id": "B"}]}]}},
        ],
    )
    ids = client(tmp_path).query_ids([("npm", "x", "1")])
    assert ids[("npm", "x", "1")] == ["A", "B"]
    assert requests_mock.request_history[1].json()["queries"][0]["page_token"] == "tok"


def test_retries_with_exponential_backoff_then_succeeds(tmp_path, requests_mock):
    sleeps: list[float] = []
    requests_mock.post(
        BATCH,
        [
            {"exc": requests.ConnectionError},
            {"status_code": 503},
            {"status_code": 429, "headers": {"Retry-After": "7"}},
            {"json": {"results": [{}]}},
        ],
    )
    c = client(tmp_path, sleep=sleeps.append, backoff=0.5)
    c.query_ids([("npm", "x", "1")])
    assert sleeps == [0.5, 1.0, 7.0]
    assert c.stats.retries == 3


def test_gives_up_after_max_retries(tmp_path, requests_mock):
    requests_mock.post(BATCH, exc=requests.Timeout)
    with pytest.raises(OSVError, match="after 3 attempts"):
        client(tmp_path, max_retries=2).query_ids([("npm", "x", "1")])
    assert len(requests_mock.request_history) == 3


@pytest.mark.parametrize(
    ("resp", "msg"),
    [
        ({"status_code": 400}, "HTTP 400"),
        ({"text": "not json"}, "invalid JSON"),
        ({"json": {"results": []}}, "mismatched"),
    ],
)
def test_non_retryable_errors(tmp_path, requests_mock, resp, msg):
    requests_mock.post(BATCH, **resp)
    with pytest.raises(OSVError, match=msg):
        client(tmp_path).query_ids([("npm", "x", "1")])
    assert len(requests_mock.request_history) == 1


# --- cache ---------------------------------------------------------------------


def test_cache_hit_avoids_network_and_no_cache_bypasses(tmp_path, requests_mock):
    requests_mock.post(BATCH, json={"results": [{"vulns": [{"id": "A"}]}]})
    requests_mock.get(f"{OSV_API}/vulns/A", json={"id": "A", "summary": "s"})
    pkgs = [("npm", "x", "1")]
    client(tmp_path).check(pkgs)
    assert len(requests_mock.request_history) == 2
    c2 = client(tmp_path)
    assert c2.check(pkgs)[pkgs[0]][0].vuln_id == "A"
    assert len(requests_mock.request_history) == 2  # served from cache
    assert c2.stats.cache_hits == 2
    client(tmp_path, use_cache=False).check(pkgs)
    assert len(requests_mock.request_history) == 4


def test_cache_expires_after_ttl(tmp_path):
    now = [1000.0]
    cache = DiskCache(tmp_path, ttl=10, clock=lambda: now[0])
    cache.set("k", {"v": 1})
    assert cache.get("k") == {"v": 1}
    now[0] += 11
    assert cache.get("k") is None
    assert cache.get("missing") is None
    (tmp_path / "junk").mkdir()
    cache.dir = tmp_path / "junk" / "file.json"  # unwritable: set() must not raise
    (tmp_path / "junk" / "file.json").write_text("x")
    cache.set("k2", 1)


def test_default_cache_dir_env(monkeypatch, tmp_path):
    monkeypatch.setenv("REPOGUARD_CACHE_DIR", str(tmp_path))
    assert OSVClient().cache.dir == tmp_path
    monkeypatch.delenv("REPOGUARD_CACHE_DIR")
    assert OSVClient().cache.dir == Path.home() / ".cache" / "repoguard"


# --- end-to-end through the scanner and CLI ------------------------------------


@pytest.fixture
def project(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    shutil.copy(FIX / "requirements.txt", proj / "requirements.txt")
    (proj / "web").mkdir()
    shutil.copy(FIX / "package-lock.json", proj / "web" / "package-lock.json")
    return proj


def _mock_osv(requests_mock):
    def batch(request, context):
        out = []
        for q in request.json()["queries"]:
            name = q["package"]["name"]
            if name == "requests":
                out.append({"vulns": [{"id": VULN_REQUESTS["id"]}]})
            elif name == "lodash":
                out.append({"vulns": [{"id": VULN_LODASH["id"]}]})
            else:
                out.append({})
        return {"results": out}

    requests_mock.post(BATCH, json=batch)
    requests_mock.get(f"{OSV_API}/vulns/{VULN_REQUESTS['id']}", json=VULN_REQUESTS)
    requests_mock.get(f"{OSV_API}/vulns/{VULN_LODASH['id']}", json=VULN_LODASH)


def test_scan_reports_vulns_and_unpinned(project, requests_mock):
    _mock_osv(requests_mock)
    opts = ScanOptions(secrets=False)
    res = run_scan(project, Config(), opts, client=client(project.parent))
    vulns = {
        (f.rule_id, f.file, f.line, f.severity)
        for f in res.findings
        if f.rule_id != "unpinned-dependency"
    }
    assert vulns == {
        ("GHSA-j8r2-6x86-q33q", "requirements.txt", 2, Severity.MEDIUM),
        ("GHSA-p6mc-m468-83gw", "web/package-lock.json", 14, Severity.HIGH),
    }
    unpinned = sorted(
        f.extra["package"] for f in res.findings if f.rule_id == "unpinned-dependency"
    )
    assert unpinned == ["numpy", "pandas", "urllib3"]
    lodash = next(f for f in res.findings if f.rule_id.startswith("GHSA-p6mc"))
    assert lodash.kind == "dependency" and lodash.extra["fixed_versions"] == ["4.17.19"]
    assert "Fixed in: 4.17.19" in lodash.message and "CVE-2020-8203" in lodash.message
    assert res.dependencies == 9 and sorted(res.manifests) == [
        "requirements.txt",
        "web/package-lock.json",
    ]


def test_vuln_allowlist_by_id_alias_and_path(project, requests_mock):
    _mock_osv(requests_mock)
    cfg = Config(allowlist=Allowlist(vulns={"CVE-2023-32681"}, paths=["web/**"]))
    res = run_scan(project, cfg, ScanOptions(secrets=False), client=client(project.parent))
    assert [f.rule_id for f in res.findings if f.rule_id != "unpinned-dependency"] == []
    assert res.suppressed == 1


def test_bad_manifest_becomes_note(tmp_path):
    (tmp_path / "package-lock.json").write_text("{oops")
    (tmp_path / "poetry.lock").write_text("")  # valid but empty
    res = run_scan(tmp_path, Config(), ScanOptions(secrets=False), client=client(tmp_path))
    assert res.findings == [] and any("could not parse" in n for n in res.notes)


def test_cli_deps(project, requests_mock, monkeypatch):
    from repoguard import cli

    monkeypatch.setattr(cli.console, "width", 200)  # avoid wrapping long IDs
    _mock_osv(requests_mock)
    runner = CliRunner()
    res = runner.invoke(app, ["scan", str(project), "--no-secrets"])
    assert res.exit_code == 1, res.output
    assert "GHSA-p6mc-m468-83gw" in res.output and "lodash@4.17.15" in res.output
    assert "9 dependencies in 2 manifest(s)" in res.output
    calls = len(requests_mock.request_history)
    res = runner.invoke(app, ["scan", str(project), "--no-secrets", "--no-deps"])
    assert res.exit_code == 0 and len(requests_mock.request_history) == calls


def test_cli_osv_failure_is_tool_error(project, requests_mock):
    requests_mock.post(BATCH, status_code=500)
    res = CliRunner().invoke(app, ["scan", str(project), "--no-secrets", "--no-cache"])
    assert res.exit_code == 2


def test_merge_aliases_groups_same_flaw_across_databases():
    ms = [
        VulnMatch("PYSEC-2023-74", "", Severity.MEDIUM, "db", ["CVE-2023-32681"], ["2.31.0"]),
        VulnMatch(
            "GHSA-j8r2-6x86-q33q",
            "leak",
            Severity.MEDIUM,
            "CVSS 6.1",
            ["CVE-2023-32681"],
            ["2.31.0"],
        ),
        VulnMatch("CVE-2023-32681", "", Severity.HIGH, "CVSS 7.0", [], []),
        VulnMatch("GHSA-x84v-xcm2-53pg", "other", Severity.HIGH, "db", ["CVE-2018-18074"], []),
    ]
    out = merge_aliases(ms)
    assert len(out) == 2
    m = next(x for x in out if x.vuln_id == "GHSA-j8r2-6x86-q33q")
    assert m.severity is Severity.HIGH  # worst of the group
    assert m.aliases == ["CVE-2023-32681", "PYSEC-2023-74"]
    assert m.fixed == ["2.31.0"] and m.summary == "leak"
