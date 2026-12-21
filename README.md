# RepoGuard

Secrets & dependency vulnerability scanner for git repositories: a Python CLI and a GitHub Action.

> Work in progress. Milestone 1 (secret detection engine) is done; the full README arrives in Milestone 7.

## Quick start (development)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
repoguard rules          # list detection rules
repoguard scan .         # scan the working tree
pytest --cov=repoguard   # run the test suite
```

## How detection works (so far)

1. **Keyword prefilter**: each rule lists cheap lowercase substrings (`ghp_`, `akia`, ...). If none appear in a file, the rule's regex never runs.
2. **Regex**: run over the whole file, so multi-line secrets such as PEM private keys match. Every quantifier is bounded, which keeps the rules safe from catastrophic backtracking (ReDoS). `tests/test_redos.py` proves it on 100 KB adversarial inputs.
3. **Entropy**: Shannon entropy in bits per character, with separate thresholds for hex (max 4 bits/char) and base64 (max 6 bits/char) strings, removes low-randomness near-misses like `sk-xxxxxxxx`.
4. **Placeholder filter**: drops `your-api-key-here`, `${TOKEN}`, `<password>`, identifiers like `settings.SECRET_KEY`, and UUIDs.
5. **Redaction**: findings store only `first4****last2` and a SHA-256 fingerprint. The raw secret never leaves the engine.

## Git history scanning

Deleting a secret in a later commit does not remove it: anyone with a clone can still `git show` the old commit. By default RepoGuard also walks history:

```bash
repoguard scan .                    # working tree + all history (git log -p --all)
repoguard scan . --no-history       # working tree only
repoguard scan . --since origin/main  # only commits in origin/main..HEAD (what a PR adds)
repoguard scan . --since 2024-06-01   # only commits after a date
repoguard scan . --max-commits 500
repoguard scan . --head-only          # only commits reachable from HEAD (CI checks)
```

- History is read with `git log -p --all --no-color --unified=0` and only **added** lines are scanned; a removed line was added by an earlier commit and is reported there.
- The parser follows hunk headers (`@@ -a,b +c,d @@`) to know exactly how many lines follow, so it reports the real line number and is never fooled by content that looks like a diff header.
- A secret that is still present is reported once, at its current location, with the commit that introduced it. A secret that exists only in history is reported at the oldest commit that added it.
- git is always run with an argument list (`shell=False`), a timeout, and `stdin` closed. Values for `--since` that start with `-` are rejected, so they cannot be smuggled in as git options (argument injection).
- In CI, check out with full history (`fetch-depth: 0`), otherwise there is nothing to walk.
- By default the CLI walks every branch and tag (`--all`), which is what you want for an audit. A CI check of one branch should use `--head-only`; the Action does this by default. With `fetch-depth: 0`, CI also downloads every other branch, so `--all` would fail `main`'s check because of a secret on someone's unmerged pull request branch. (The demo PR caught exactly this.)

## Configuration and allowlisting

Put a `.repoguard.toml` in the scanned directory (or pass `--config FILE`):

```toml
[scan]
max_file_size = 1000000   # bytes, larger files are skipped
history = true
max_commits = 5000

[allowlist]
paths = ["tests/fixtures/**", "*.lock"]   # ** spans directories; no "/" = any directory
regexes = ["EXAMPLE$"]                      # matched against the secret itself
fingerprints = ["3f1c...e9"]                # SHA-256 fingerprint from a report
```

Or silence one line in place with a `repoguard:ignore` comment (in any comment syntax). Command-line flags override the config file, which overrides the defaults. Unknown keys are an error, so a typo such as `path =` instead of `paths =` cannot silently allowlist nothing.

## Dependency vulnerability scanning (OSV.dev)

RepoGuard finds lockfiles and manifests in the scanned tree and checks every pinned package against [OSV.dev](https://osv.dev):

| File | Ecosystem | Notes |
|---|---|---|
| `requirements*.txt`, `requirements/*.txt` | PyPI | Only exact pins (`==`, `===`) can be checked; ranges, wildcards and bare names are reported as `info`-level `unpinned-dependency` findings. |
| `package-lock.json` (lockfile v2/v3) | npm | Reads the `packages` map, including transitive and nested `node_modules`. v1 lockfiles produce a note. |
| `poetry.lock` | PyPI | Skips git, path and URL sources, which OSV cannot match. |

```bash
repoguard scan . --no-secrets    # dependencies only
repoguard scan . --no-deps       # secrets only, fully offline
repoguard scan . --no-cache      # ignore the 24h response cache
```

How it works:
1. `POST /v1/querybatch` with up to 1000 `{name, version, ecosystem}` queries per request (following `next_page_token`), then `GET /v1/vulns/{id}` once per distinct advisory.
2. **Privacy:** only package name, version and ecosystem are sent. No file contents, paths or secrets. A test asserts the request body has no other keys.
3. **Reliability:** (5 s connect, 30 s read) timeouts. Connection errors, timeouts, HTTP 429 and 5xx are retried with exponential backoff, honouring `Retry-After`. Other 4xx fail immediately. If OSV stays unreachable, the scan exits with code 2 (tool error) rather than silently passing.
4. **Severity:** the CVSS v3 base score is computed from the vector string (OSV stores the vector, not the number), then the database's own rating (`MODERATE` → medium), then `medium` by default. CVSS v4 vectors are not scored yet and fall through to the database rating.
5. **De-duplication:** the same flaw often appears as a GHSA, a PYSEC/ecosystem advisory and a CVE, linked through `aliases`. Records with overlapping ids are merged (union-find), keeping the worst severity and the union of fixed versions. On a sample project this reduced 38 raw records to 23 distinct flaws.
6. **Cache:** responses are kept in `~/.cache/repoguard/` (or `$REPOGUARD_CACHE_DIR`) for 24 hours and written atomically. A cached re-scan makes no network calls.

Accept a known risk with `[allowlist] vulns = ["GHSA-...", "CVE-..."]` (matches the id or any alias).

## Output formats and exit codes

```bash
repoguard scan . --format console                 # default: coloured table + summary
repoguard scan . --format json  | jq .summary     # stdout holds only JSON; summary goes to stderr
repoguard scan . --format sarif --output repoguard.sarif
repoguard scan . --fail-on high                   # gate threshold: low | medium | high | critical
```

| Exit code | Meaning |
|---|---|
| `0` | No finding at or above `--fail-on` (default `medium`, or `[scan] fail_on`) |
| `1` | At least one finding at or above the threshold |
| `2` | Tool error: invalid config or flags, git or OSV failure, unwritable output, or any unexpected crash |

Exit code 2 is deliberately separate from 1, and every unexpected exception is mapped to it. Python's own default for an uncaught exception is exit status 1, which a CI gate would misread as "findings". `info` findings (unpinned dependencies) never fail a build.

**SARIF 2.1.0** (for GitHub code scanning):
- One run. `tool.driver.rules` holds every built-in secret rule, plus one rule per dependency advisory found. Each rule has `shortDescription`, `help`, `defaultConfiguration.level` and `properties.security-severity`.
- Levels: critical and high map to `error`, medium to `warning`, low and info to `note`. `security-severity` keeps the finer rating for GitHub's Critical/High/Medium/Low labels.
- Each result has `ruleId`/`ruleIndex`, a message, and a `%SRCROOT%`-relative, percent-encoded location with `startLine`/`startColumn`. `partialFingerprints["repoguard/v1"]` lets GitHub track an alert across runs.
- Dependency results point at the manifest line that pins the package. History results point at the file and line in the commit that added the secret, with the commit and date in `properties`.
- `tests/test_sarif.py` validates output against the official OASIS SARIF 2.1.0 JSON schema, vendored in `tests/`.

No output format can contain a raw secret: reporters only ever see `Finding` objects, which hold the redacted value and the fingerprint.

## GitHub Action

Add `.github/workflows/repoguard.yml` to any repository:

```yaml
name: RepoGuard
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write   # lets the workflow upload results to the Security tab

jobs:
  repoguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0       # full history, so leaked-then-deleted secrets are found
          persist-credentials: false

      - uses: HardikKari/repoguard@v0.1.0
        with:
          fail-on: medium
          # On pull requests, scan only the commits the PR adds:
          since: ${{ github.event_name == 'pull_request' && github.event.pull_request.base.sha || '' }}

      - uses: github/codeql-action/upload-sarif@v4
        if: always() && hashFiles('repoguard.sarif') != ''   # upload even when the scan fails
        with:
          sarif_file: repoguard.sarif
          category: repoguard
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan |
| `fail-on` | `medium` | Fail if any finding is at or above `low`, `medium`, `high` or `critical` |
| `scan-history` | `true` | Also scan git history |
| `since` | (empty) | Only scan history after this commit, ref or date |
| `all-branches` | `false` | Scan every fetched branch's history, not just the checked-out one |
| `deps` | `true` | Check lockfiles against OSV.dev |
| `sarif-file` | `repoguard.sarif` | Where the SARIF report is written |

The Action prints the readable table in the job log and writes the SARIF file from the same scan (`--sarif FILE`). To make a failing scan actually block merging, mark the RepoGuard check as **required** in the branch protection settings.

Design notes:
- **No script injection.** Inputs reach the shell only through environment variables, never pasted in with `${{ }}`. A crafted value such as a branch name containing `"; curl … | sh` therefore stays plain text.
- **Pinned dependencies.** This repository's own workflows pin every third-party action to a full commit SHA (a tag can be moved to malicious code; a SHA cannot), and Dependabot proposes updates.
- **Least privilege.** Workflows default to `contents: read`; only the scan job gets `security-events: write`. `persist-credentials: false` keeps the job token out of `.git/config`.
- **The scan result is enforced in a separate step** after the SARIF file is written, so results reach the Security tab even when the check fails.

This repository runs RepoGuard on itself in [`self-scan.yml`](.github/workflows/self-scan.yml): on every push and pull request, plus weekly to catch newly published CVEs. Test fixtures are allowlisted by path.
