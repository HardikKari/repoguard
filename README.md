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
