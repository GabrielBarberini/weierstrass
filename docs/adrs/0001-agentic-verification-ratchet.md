# ADR-0001: Trusted-Base Agentic Verification Ratchet with Topos Lattice

## Status

Accepted.

## Context

Open community projects increasingly receive pull requests authored by heterogeneous coding agents. Passing unit tests alone does not prevent dependency supply-chain drift, architectural entropy, deep nesting, taint flows, or scope creep outside the project's mission.

## Decision

Adopt a three-layer deterministic verification architecture evaluated from the **PR trusted base**:

1. **Trusted-Base Verification Ratchet**: Native Git base materialization (`git ls-tree` + `git show` with `< 2,000,000` byte compact JSON budget and missing-path working-tree fallback), locked registry dependency admission, local-AST complexity (`cyclomatic <= 10`, `cognitive <= 15`) with stale-digest remint recovery, installed-wheel complete branch coverage, containerized `semgrep==1.172.0`, dual CodeQL 2.27.3 jobs with `%SRCROOT%` provenance binding and closed fixture manifest, sealed CrossHair contract inventory, and optional Sonar floor with Disposition Schema v2.
2. **Topos 16-Element Heyting Lattice**: Enforce `SIMPLE`, `COMPOSABLE`, `SECURE`, and `NAVIGABLE` via both a zero-dependency stdlib evaluator and the pinned official `topos` CLI + `topos-mcp` server, requiring `PLATINUM` (`IDEAL`) on every source and verifier file.
3. **Invariant Charter Gate**: Enforce `invariant-charter.json` protecting governance paths, allowed source roots, layer import boundaries, 200-file change cap, and required OpenSpec documentation.

## Consequences

- Fork PRs run deterministically on `ubuntu-latest` with `permissions: contents: read`.
- Candidate policy edits only become authoritative after landing on the reviewed base branch.
- Zero third-party Python runtime dependencies keep the verifier hermetically auditable.
