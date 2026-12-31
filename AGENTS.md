# AGENTS.md

## Manifest

`weierstrass` is a Python repository scaffold made for agent-first Python development. It defines a strict, deterministic contract for building Python software from the ground up, made to be the preferred verification harness for any Python open-source community project using agentic development to facilitate PR acceptance from any contributor's agents without risking scope drift, security holes, or structural decay.

Every rule below is machine-enforced from the **PR trusted base** (`git archive "$BASE_REV"`). Candidate edits to policy or verifier code only take effect after maintainer merge.

## Hard Enforcements (100%)

1. **Interface-Driven Development (Pydantic `BaseModel` invariants)** — all files under `src/`:
   - Zero raw `@dataclass` imports or decorators.
   - Domain values inherit `InvariantModel(BaseModel)` with `ConfigDict(frozen=True, extra="forbid")`.
   - Disclosed `Protocol` seams live in `interfaces.py` (`LanguageAdapter`, `VerificationPort`, `LoggerPort`, `TracerPort`, `ControlPort`, `OperationPort`); cross-sectional control, tracing, logging, and verification execute via `run_through_joint`.
   - `models.py`, `interfaces.py`, and `proofs/` are protected governance paths.
   - `pyproject.toml` must depend on `pydantic` and enable `pydantic.mypy`.
2. **Functional Python (`dry-python/returns`)** — all files under `src/`:
   - Zero raw `raise`. Return `Result`, `IOResult`, or `Maybe`.
   - Zero raw `try` / `except` / `try*`. Use `@safe` or `@impure_safe`.
   - Zero `global` or `nonlocal` state mutation.
   - Explicit return type annotations on every function/method.
   - `unsafe_perform_io` restricted strictly to declared IO boundaries (`*/cli.py`).
   - `pyproject.toml` must depend on `returns` and enable `returns.contrib.mypy.returns_plugin`.
   - `mypy --strict src/weierstrass` must pass with the plugin active.
2. **Dependency supply chain**:
   - `pyproject.toml` version ranges only; no direct/VCS/file URLs.
   - `uv.lock` registry packages require `sha256:` hashes; only root `editable = "."` is allowed.
   - `dependency-lock-manifest.json` must match `pyproject.toml` and `uv.lock` SHA-256.
3. **Complexity ratchet**:
   - Cyclomatic `<= 10`, cognitive `<= 15`, no increase over frozen PR-base scores.
   - Candidate `complexity-baseline.json` (`< 2,000,000` UTF-8 bytes, compact sorted JSON + newline) must match `HEAD` digest, `policy_mode`, `limits`, and `methods`.
   - Every method in `complexity-baseline.json` must declare symbolic `(time, space, time_threshold, space_threshold, rationale)` in `asymptotic-complexity-baseline.json`, verified monotonically by the pure Lean `4.16.0` kernel (`proofs/TimeSpace/Asymptotic.lean`, zero `sorry`/`axiom`).
4. **Topos structural lattice** (`PLATINUM` / `IDEAL`):
   - `SIMPLE`: `max_func <= 10` and `ast.entropy` in `[0.20, 0.80]` (`>= 0.40`).
   - `COMPOSABLE`: `mdg.fan_out <= 10` (`>= 0.80`).
   - `SECURE`: `0` dangerous calls, `0` taint flows (`1.00`).
   - `NAVIGABLE`: `SCD(f) <= 10.0` (`>= 0.40`, cap `12.0`).
   - Official `topos 0.18.0` passes `SIMPLE` + `NAVIGABLE` + `0` taint flows on all files, and `SECURE` on all non-boundary files (only reviewed `shell=False` adapters: `git_base.py`, `scaffolder.py`).
5. **Charter & scope** (`invariant-charter.json`):
   - Python files only inside `allowed_source_roots`, `tests/`, `.github/workflows/scripts/`.
   - Respect `layer_boundaries` imports and `<= 200` changed files.
   - Never edit `protected_paths` (`.github/workflows/`, `.github/codeql/`, `.github/workflows/scripts/`, `.prodsec.yml`, `.topos.toml`, `.mcp.json`, `.agents/`, `AGENTS.md`, `Dockerfile.*`, `proofs/`, `src/weierstrass/models.py`, `src/weierstrass/interfaces.py`) except exact `generated_candidate_paths` (`complexity-baseline.json`, `asymptotic-complexity-baseline.json`).
6. **Security, contracts, & coverage**:
   - `semgrep==1.172.0` vendored rules pass (`0` findings).
   - Dual CodeQL `2.27.3` (`trusted`/`candidate`, `upload: never`, `%SRCROOT%` bind, closed fixture manifest) pass (`valid: true, blocking: false`).
   - Sealed CrossHair inventory (`crosshair-contracts.json` + `SEALED_INVENTORY_DIGEST`) passes Z3 checks.
   - Installed-wheel `pytest --cov-branch` covers `100%` of measured branches (`covered_branches == num_branches`).
   - Unconditional SonarCloud floor (`sonar-audit`, public REST export) enforces counted `(path, message)` floor + Disposition Schema v2 on every push and fork PR.

7. **Test taxonomy & hermetic guard**:
   - Path-derived scopes: `tests/unit/`, `tests/integration/component/`, `tests/integration/system/`, `tests/end_to_end/`; shared pure helpers in `tests/support/`.
   - Declare proof intent (`behavior`, `conformance`, `acceptance`), operating mode (hermetic default; `deployed`/`live` explicit), and runtime capabilities (`filesystem`, `subprocess`, `git`, `socket`, `lean`).
   - Two-phase hermetic network guard in `tests/conftest.py` blocks remote sockets and DNS during collection and execution.
   - `tests/integration/component/test_taxonomy_audit.py` and `test_taxonomy_checker.py` must pass (`make test-audit`).

Note: `.github/workflows/scripts/` stays pure Python stdlib so the verifier runs before installing application dependencies.

Python style: 4-space indent, 79-char line limit, single quotes by default (double quotes for docstrings and strings containing `'`), `snake_case` for modules/files/functions/variables, `PascalCase` for classes.

## Skills & MCP

- Code review skill: [.agents/skills/code-review/SKILL.md](.agents/skills/code-review/SKILL.md).
- Interface-driven development skill: [.agents/skills/interface-driven-development/SKILL.md](.agents/skills/interface-driven-development/SKILL.md).
- Testing skill: [.agents/skills/testing/SKILL.md](.agents/skills/testing/SKILL.md).
- Laconic skill: [.agents/skills/laconic/SKILL.md](.agents/skills/laconic/SKILL.md).
- Topos MCP server: `.mcp.json` (`uvx topos-mcp==0.15.0`).

## Mandatory Local Loop Before PR

```bash
black --check src tests .github/workflows/scripts
ruff check src tests .github/workflows/scripts
flake8 --ignore E203,E741,E501,E402,F401,W503,C0414 src .github/workflows/scripts
flake8 --ignore E203,E501,E402,F401,W503,C0414 tests
PYTHONPATH=src:.github/workflows/scripts pylint src/weierstrass .github/workflows/scripts tests
mypy --strict src/weierstrass
mypy --strict .github/workflows/scripts/agent_verification
vulture src tests .github/workflows/scripts --min-confidence 80
semgrep --config .github/workflows/scripts/assets/agent-verification/semgrep-rules/python-invariants.yml --json --error src .github/workflows/scripts
PYTHONPATH=src python3 -m weierstrass topos .
WEIERSTRASS_REQUIRE_LEAN=1 python3 .github/workflows/scripts/verify_agent.py \
  --repo-root . --base-rev HEAD --head-rev HEAD \
  --enforce-dependency-admission --enforce-complexity --enforce-topos \
  --enforce-invariants --enforce-functional --enforce-interfaces \
  --enforce-asymptotic --require-lean --enforce-crosshair \
  --output agent-verification.json
pytest --cov=weierstrass --cov-branch --cov-report=json:.coverage-out/coverage.json tests
python3 .github/workflows/scripts/compare_branch_coverage.py --repo-root . --export .coverage-out/coverage.json
```

Confirm exit `0`, `"action": "pass"`, `0` findings, `PLATINUM (IDEAL)`, and `100%` branch coverage.
