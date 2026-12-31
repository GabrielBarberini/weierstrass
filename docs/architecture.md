# Architecture

A 5-minute guide to how `weierstrass` keeps agentic and human contributions safe without leaking CI scripts into every project.

## Three-Layer Design

```mermaid
flowchart LR
  Pkg["weierstrass wheel (PyPI)<br/>src/weierstrass/ + audit/"]
  State[".weierstrass/<br/>charter, policies, baselines,<br/>Semgrep rules, CrossHair seal"]
  CI["Thin CI adapter<br/>(GitHub Actions, GitLab, local)"]

  CI -->|"installs PR-base version"| Pkg
  Pkg -->|"reads PR-base state via git show"| State
  Pkg -->|"wst audit -> JSON report"| CI
```

- **Engine (`src/weierstrass/audit/`)**: Ships inside the `weierstrass` wheel on PyPI and exposes `wst audit` (plus `wst coverage`, `wst codeql-bind`, `wst codeql-enforce`, `wst sonar-fetch`, `wst mint`, `wst topos`, `wst init`). Every module obeys the same `dry-python/returns`, Pydantic `InvariantModel`, Topos `PLATINUM`, and `100%` branch coverage rules as product code.
- **Repository state (`.weierstrass/`)**: Pure declarative data—charter, scope policy, toolchain pins, complexity/Topos/Sonar/coverage baselines, CrossHair inventory + SHA-256 seal, and vendored Semgrep rules.
- **CI adapter (`.github/workflows/`)**: Stays strictly inside this repository (excluded from PyPI builds and `wst init`). Any CI system or developer shell can run the exact same gates via `wst audit`.

## Trusted-Base Execution

A contributor PR must never weaken the rules grading it:

- **Downstream projects**: CI reads the pinned `weierstrass` version from `git show <BASE_REV>:.weierstrass/toolchain.json`, installs that immutable wheel from PyPI, and runs `wst audit --base-rev <BASE_REV> --head-rev <HEAD_REV>`. Policies, baselines, and `.weierstrass/crosshair-seal.json` are read from `<BASE_REV>` via native Git objects.
- **Self-hosting (`weierstrass` itself)**: CI builds the `weierstrass` wheel from `git archive <BASE_REV>` into `/tmp/trusted-venv` and runs that PR-base `wst` against the candidate PR.

Policy changes take effect only after maintainer merge, starting on the next PR.

## What Lean 4 Proves (and What It Does Not)

`proofs/TimeSpace/Asymptotic.lean` does **not** infer Big-O automatically from dynamic Python ASTs (which is undecidable in general). Instead:

1. Contributors and agents declare symbolic `(time, space, time_threshold, space_threshold, rationale)` bounds per function in `.weierstrass/asymptotic-complexity-baseline.json`.
2. `wst audit` checks 1-to-1 coverage against the Python tree digest and compiles generated theorems against `TimeSpace.Asymptotic` (zero `sorry`/`axiom`).
3. Lean 4 mathematically verifies that every declared bound stays within its threshold and never regresses against the PR base.

Reviewers still inspect whether declared bounds match the code's actual runtime behavior.

## Glossary

| Term | Meaning |
| :--- | :--- |
| **Charter** | `.weierstrass/invariant-charter.json`: declares the project goal, non-goals, allowed source roots, protected paths, layer import boundaries, and changed-file cap. |
| **Ratchet** | A baseline read from the PR base that prevents scores, coverage, or issue counts from getting worse while allowing improvements. |
| **Minting** | Running `wst mint` after an intentional reviewed change to regenerate baselines, manifest hashes, and `.weierstrass/crosshair-seal.json`. |
| **Topos medal** | Heyting meet over four independent pillars (`SIMPLE`, `COMPOSABLE`, `SECURE`, `NAVIGABLE`). `PLATINUM` (`IDEAL`) means every file passed all four. |
| **CrossHair seal** | SHA-256 digest of `.weierstrass/crosshair-contracts.json` stored in `.weierstrass/crosshair-seal.json` so unreviewed contract edits fail with `contract-inventory-drift`. |
| **Floor promotion** | Merging a reviewed update to `.weierstrass/` baselines so future PRs are graded against the new baseline. |
