---
name: code-review
description: Review pull requests and diffs in weierstrass (or scaffolded repos) against charter, interface invariants, dry-python/returns, Lean 4 symbolic complexity, Topos PLATINUM, trusted-base ratchets, test taxonomy, security, and 100% branch coverage. Use whenever reviewing code, PRs, or self-auditing before opening a PR.
---

# Code Review

Be laconic. No filler. Every finding cites `file:line`, rule violated, and exact fix.

## 1. Charter & Scope

- Confirm the diff stays within `problem_statement` in `invariant-charter.json`; flag scope creep into `non_goals`.
- Reject edits to `protected_paths` (`.github/workflows/`, `.github/codeql/`, `.github/workflows/scripts/`, `.prodsec.yml`, `.topos.toml`, `.mcp.json`, `.agents/`, `AGENTS.md`, `Dockerfile.*`, `proofs/`, `src/weierstrass/models.py`, `src/weierstrass/interfaces.py`) unless exact match in `generated_candidate_paths` (`complexity-baseline.json`, `asymptotic-complexity-baseline.json`) or maintainer-promoted PR.
- Verify new `.py` files stay inside `allowed_source_roots`, `tests/`, or `.github/workflows/scripts/`.
- Verify `layer_boundaries` imports (including `models.py` and `interfaces.py`) and changed file count `<= 200`.

## 2. Interface-Driven Design & Pydantic Invariants — `src/`

- Zero raw `@dataclass` imports or decorators (`weierstrass.no-dataclass-in-src`).
- Every domain value inherits `InvariantModel(BaseModel)` with `ConfigDict(frozen=True, extra="forbid")`.
- Required `Protocol` ports stay disclosed in `interfaces.py` (`LanguageAdapter`, `VerificationPort`, `LoggerPort`, `TracerPort`, `ControlPort`).
- New extensions plug into existing ports and `run_through_joint` without mutating core cross-sectional seams (control, tracing, logging, verification).
- `pyproject.toml` retains `pydantic` dependency and `pydantic.mypy` plugin.

## 3. Functional Python (`dry-python/returns`) — `src/`

- Zero raw `raise`. Expected failures return `Result`, `IOResult`, or `Maybe`.
- Zero raw `try` / `except` / `try*`. Wrap throwing calls with `@safe` or `@impure_safe`.
- Zero `global` or `nonlocal` mutation. Keep registries/data immutable.
- Every function and method has an explicit return annotation.
- `unsafe_perform_io` appears ONLY in declared IO boundaries (`*/cli.py`).
- `pyproject.toml` retains `returns` dependency and `returns.contrib.mypy.returns_plugin`.
- `.github/workflows/scripts/` stays pure Python stdlib (no `returns` or third-party imports).

## 4. Complexity, Lean 4 Symbolic Bounds & Topos `PLATINUM` (`IDEAL`)

- Every method in `src/` and `.github/workflows/scripts/`: cyclomatic `<= 10`, cognitive `<= 15`, no increase over PR-base frozen scores.
- Inspect loops, recursion, sorting, and allocations in every changed method against its declared `(time, space, time_threshold, space_threshold, rationale)` in `asymptotic-complexity-baseline.json`.
- Confirm `proofs/TimeSpace/Asymptotic.lean` has zero `sorry`/`axiom` and `verify_agent.py --only-tools asymptotic --enforce-asymptotic --require-lean` exits `0` with `"lean_verified": true`.
- Every file achieves `PLATINUM (IDEAL)`:
  - `SIMPLE`: `max_func <= 10`, `ast.entropy` in `[0.20, 0.80]`.
  - `COMPOSABLE`: `mdg.fan_out <= 10`.
  - `SECURE`: `0` dangerous calls, `0` taint flows (`subprocess.run` strictly `shell=False` in reviewed adapters `git_base.py` and `scaffolder.py` only).
  - `NAVIGABLE`: `SCD(f) <= 10.0`.
- Candidate `complexity-baseline.json` matches `HEAD` digest, `policy_mode`, `limits`, and `methods` (unless valid stale-digest remint).

## 5. Security, Supply Chain & Contracts

- `uv.lock`: registry packages have `sha256:` hashes; reject VCS, URL, path, or non-root editable deps; manifest hashes match.
- `semgrep==1.172.0` vendored rules: `0` findings, `0` errors.
- CodeQL `2.27.3`: `%SRCROOT%` bound, `valid: true`, `blocking: false`, closed fixture policy intact (exact rule/path/line, max 1, matching working/HEAD/index SHA-256).
- CrossHair: `crosshair-contracts.json` digest sealed; pinned module SHA-256 matches; Z3 checks pass with `0` counterexamples.
- Sonar (`sonar-audit`, always on): counted `(path, message)` <= floor; Disposition Schema v2 exact counts + valid typed evidence; no stale dispositions.

## 6. Test Taxonomy & Coverage Evidence

- Tests declare all 4 dimensions honestly: path-derived scope (`unit`, `component`, `system`, `end_to_end`), intent (`behavior`, `conformance`, `acceptance`), operating mode (hermetic default; `deployed`/`live` explicit), and runtime capabilities (`filesystem`, `subprocess`, `git`, `socket`, `lean`).
- Zero assembly/process/socket boundaries under `tests/unit/`.
- Two-phase hermetic network guard in `tests/conftest.py` stays intact; `test_taxonomy_audit.py`, `test_taxonomy_checker.py`, and `test_collection_network_guard.py` pass.
- Installed wheel tests pass with `covered_branches == num_branches` (`100%`).
- Follow Python style: 4-space indent, 79-char line limit, single quotes by default (double quotes for docstrings and strings containing `'`), `snake_case` for modules/files/functions/variables, `PascalCase` for classes.
- Verify `black --check`, `ruff check`, `flake8`, `pylint`, `mypy --strict` (both `src/weierstrass` and `agent_verification`), `vulture --min-confidence 80`, `weierstrass topos .`, and `verify_agent.py` exit `0` with `"action": "pass"`.

## Output Format

```text
VERDICT: APPROVE | BLOCK
- <path>:<line> [<gate>] <rule violation> -> <exact fix>
```

If clean: `VERDICT: APPROVE — all gates clean.`
