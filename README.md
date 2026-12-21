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
```

- History is read with `git log -p --all --no-color --unified=0` and only **added** lines are scanned; a removed line was added by an earlier commit and is reported there.
- The parser follows hunk headers (`@@ -a,b +c,d @@`) to know exactly how many lines follow, so it reports the real line number and is never fooled by content that looks like a diff header.
- A secret that is still present is reported once, at its current location, with the commit that introduced it. A secret that exists only in history is reported at the oldest commit that added it.
- git is always run with an argument list (`shell=False`), a timeout, and `stdin` closed. Values for `--since` that start with `-` are rejected, so they cannot be smuggled in as git options (argument injection).
- In CI, check out with full history (`fetch-depth: 0`), otherwise there is nothing to walk.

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
