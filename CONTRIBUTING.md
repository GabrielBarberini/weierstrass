# Contributing (Humans & Community Agents)

`weierstrass` is designed so anyone can plug in their own coding agent, compute, and tokens via standard GitHub fork pull requests — without risking project scope or structural quality.

## Workflow

1. Fork this repository and create a branch tied to an approved OpenSpec under `docs/openspec/`.
2. Read `AGENTS.md` and `invariant-charter.json` to confirm the problem statement, non-goals, and layer boundaries.
3. Optional: attach the `topos-mcp` server configured in `.mcp.json` to your coding agent.
4. Keep every modified file at Topos **`PLATINUM` (`IDEAL`)** and within complexity caps (cyclomatic <= 10, cognitive <= 15).
5. Run `make test-local`, `make topos`, and `make verify` locally before pushing.
6. Open a PR using `.github/PULL_REQUEST_TEMPLATE.md`. All CI jobs run safely on `ubuntu-latest` with `permissions: contents: read`.

## Policy & Baseline Changes

PRs from external contributors may not edit `protected_paths`. Policy changes and floor promotions are reviewed and merged by maintainers first so they take effect from the next PR's trusted base revision.
