# Verification Floor Promotion & Maintenance

This guide governs maintainer updates to trusted-base policy assets and baselines under `.github/workflows/scripts/assets/agent-verification/`.

## General Rule

CI materializes scripts, policies, and baselines from the **PR base**. Candidate policy edits therefore take effect on the *next* PR after reviewed merge.

## Minting Updated Baselines

Run after intentional, reviewed architectural changes or dependency updates:

```bash
PYTHONPATH=src python3 -m weierstrass mint --repo-root . --source-revision "$(git rev-parse HEAD)"
```

`weierstrass mint` deterministically updates, in exact sealing order:

1. `crosshair-contracts.json` module SHA-256 digests and `SEALED_INVENTORY_DIGEST` in `crosshair_gate.py`.
2. `dependency-lock-manifest.json` hashes for `pyproject.toml` and `uv.lock`.
3. `complexity-baseline.json` as compact sorted-key UTF-8 JSON with one trailing newline (`< 2,000,000` bytes).
4. `topos-baseline.json` recording per-file 4-pillar scores, Heyting verdict, and `PLATINUM` medal.

## Stale-Digest Complexity Remint

When the PR-base `complexity-baseline.json` has a stale `source_digest`, CI admits `complexity=partial` with `complexity-baseline-unavailable` **only** when all three conditions hold:

1. HEAD's hashed `src/` and `.github/workflows/scripts/` Python tree equals the base tree.
2. The candidate baseline matches a trusted-base regeneration (exact `source_digest` and `methods`; `source_revision` must be a valid 40-char SHA-1).
3. Dependency admission passes and Semgrep is `pass` or `no-eligible`.

## CodeQL & Sonar Dispositions

- CodeQL fixture dispositions live in `.github/codeql/fixture-dispositions.json` (closed schema, `max_occurrences: 1`, exact rule/path/line, matching working-tree symlink-free SHA-256, `HEAD` blob SHA-256, and Git index mode `100644` + blob OID).
- Sonar Disposition Schema v2 binds exact `(path, message)` and `count` to typed evidence (`code_path`, `symbol`, `pytest_node`, `framework_contract`, `tracked_decision`). Removing a floor entry requires removing its stale disposition.
- `.prodsec.yml` excludes **only** `complexity-baseline.json` because the generated inventory can exceed the bot's 1 MiB transport limit.
