# AGENTS.md

## Manifest

`weierstrass` is a Python repository scaffold made for agent-first Python development. Its verification engine ships inside the `weierstrass` package (`src/weierstrass/audit/`) as `wst audit`, reading declarative policies and baselines from `.weierstrass/`.

Every rule below is machine-enforced from the **PR trusted base** (`git archive "$BASE_REV"`). Candidate edits to policy or verifier code only take effect after maintainer merge.

## Hard Enforcements (100%)

1. **Interface-Driven Development (Pydantic `BaseModel` invariants)** — all files under `src/`:
   - Zero raw `@dataclass` imports or decorators.
   - Domain values inherit `InvariantModel(BaseModel)` with `ConfigDict(frozen=True, extra="forbid")`.
   - Disclosed `Protocol` seams live in `interfaces.py` (`LanguageAdapter`, `VerificationPort`, `LoggerPort`, `TracerPort`, `ControlPort`, `OperationPort`); cross-sectional control, tracing, logging, and verification execute via `run_through_joint`.
   - `models.py`, `interfaces.py`, and `proofs/` are protected governance paths.
   - `pyproject.toml` must depend on `pydantic` and enable `pydantic.mypy`.
2. **Functional Python (`dry-python/returns`)** — all files under `src/` (including `src/weierstrass/audit/`):
   - Zero raw `raise`. Return `Result`, `IOResult`, or `Maybe`.
   - Zero raw `try` / `except` / `try*`. Use `@safe` or `@impure_safe`.
   - Zero `global` or `nonlocal` state mutation.
   - Explicit return type annotations on every function/method.
   - `unsafe_perform_io` restricted strictly to declared IO boundaries (`*/cli.py`).
   - `pyproject.toml` must depend on `returns` and enable `returns.contrib.mypy.returns_plugin`.
   - `mypy --strict src/weierstrass` must pass with the plugin active.
3. **Dependency supply chain**:
   - `pyproject.toml` registry version ranges only.
   - `uv.lock` registry packages require `sha256:` hashes; only root `editable = "."` is allowed.
   - `.weierstrass/dependency-lock-manifest.json` must match `pyproject.toml` and `uv.lock` SHA-256.
4. **Complexity ratchet**:
   - Cyclomatic `<= 10`, cognitive `<= 15`, no increase over frozen PR-base scores.
   - Candidate `.weierstrass/complexity-baseline.json` (`< 2,000,000` UTF-8 bytes, compact sorted JSON + newline) must match `HEAD` digest, `policy_mode`, `limits`, and `methods`.
   - Every method in `complexity-baseline.json` must declare symbolic `(time, space, time_threshold, space_threshold, rationale)` in `.weierstrass/asymptotic-complexity-baseline.json`, verified monotonically by the pure Lean `4.16.0` kernel (`proofs/TimeSpace/Asymptotic.lean`, zero `sorry`/`axiom`).
5. **Topos structural lattice** (`PLATINUM` / `IDEAL`):
   - `SIMPLE`: `max_func <= 10` and `ast.entropy` in `[0.20, 0.80]` (`>= 0.40`); monotonic `abs(e - 0.5)` ratchet against PR-base `topos-baseline.json`.
   - `COMPOSABLE`: `mdg.fan_out <= 10` (`>= 0.80`).
   - `SECURE`: `0` dangerous calls, `0` taint flows (`1.00`).
   - `NAVIGABLE`: `SCD(f) <= 10.0` (`>= 0.40`, cap `12.0`).
   - Official `topos 0.18.0` passes `SIMPLE` + `NAVIGABLE` + `0` taint flows on all files, and `SECURE` on all non-boundary files (only reviewed `shell=False` adapters: `src/weierstrass/audit/git_base.py`, `src/weierstrass/scaffolder.py`).
6. **Charter & scope** (`.weierstrass/invariant-charter.json`):
   - Python files only inside `allowed_source_roots` and `tests/`.
   - Respect `layer_boundaries` imports and `<= 200` changed files.
   - Never edit `protected_paths` (`.github/workflows/`, `.github/codeql/`, `.github/dependabot.yml`, `.prodsec.yml`, `.weierstrass/`, `.topos.toml`, `.mcp.json`, `.agents/`, `AGENTS.md`, `SECURITY.md`, `Dockerfile.*`, `proofs/`, `src/weierstrass/models.py`, `src/weierstrass/interfaces.py`) except exact `generated_candidate_paths` (`.weierstrass/complexity-baseline.json`, `.weierstrass/asymptotic-complexity-baseline.json`).
7. **Security, contracts, & coverage**:
   - `semgrep==1.172.0` vendored rules (`.weierstrass/semgrep-rules/python-invariants.yml`) pass (`0` findings).
   - Dual CodeQL `2.27.3` (`trusted`/`candidate`, `upload: never`, `wst codeql-bind`, `wst codeql-enforce`, closed fixture manifest) pass (`valid: true, blocking: false`).
   - Sealed CrossHair inventory (`.weierstrass/crosshair-contracts.json` + `.weierstrass/crosshair-seal.json`) passes Z3 checks.
   - Installed-wheel `pytest --cov-branch` covers `100%` of measured branches (`covered_branches == num_branches`).
   - Unconditional SonarCloud floor (`wst sonar-fetch` + `wst audit --only-tools sonar --enforce-sonar`) enforces counted `(path, message)` floor + Disposition Schema v2 on every push and fork PR.
8. **Test taxonomy & hermetic guard**:
   - Path-derived scopes: `tests/unit/`, `tests/integration/component/`, `tests/integration/system/`, `tests/end_to_end/`; shared pure helpers in `tests/support/`.
   - Declare proof intent (`behavior`, `conformance`, `acceptance`), operating mode (hermetic default; `deployed`/`live` explicit), and runtime capabilities (`filesystem`, `subprocess`, `git`, `socket`, `lean`).
   - Two-phase hermetic network guard in `tests/conftest.py` blocks remote sockets and DNS during collection and execution.
   - `tests/integration/component/test_taxonomy_audit.py` and `test_taxonomy_checker.py` must pass (`make test-audit`).

Python style: 4-space indent, 79-char line limit, single quotes by default (double quotes for docstrings and strings containing `'`), `snake_case` for modules/files/functions/variables, `PascalCase` for classes.

## Skills & Docs

- Architecture guide: [docs/architecture.md](docs/architecture.md).
- Code review skill: [.agents/skills/code-review/SKILL.md](.agents/skills/code-review/SKILL.md).
- Interface-driven development skill: [.agents/skills/interface-driven-development/SKILL.md](.agents/skills/interface-driven-development/SKILL.md).
- Testing skill: [.agents/skills/testing/SKILL.md](.agents/skills/testing/SKILL.md).
- Laconic skill: [.agents/skills/laconic/SKILL.md](.agents/skills/laconic/SKILL.md).
- No-negative-enum skill: [.agents/skills/no-negative-enum/SKILL.md](.agents/skills/no-negative-enum/SKILL.md).
- Topos MCP server: `.mcp.json` (`uvx topos-mcp==0.15.0`).

## Mandatory Local Loop Before PR

```bash
black --check src tests
ruff check src tests
flake8 --ignore E203,E741,E501,E402,F401,W503,C0414 src
flake8 --ignore E203,E501,E402,F401,W503,C0414 tests
PYTHONPATH=src pylint src/weierstrass tests
mypy --strict src/weierstrass
vulture src tests --min-confidence 80
semgrep --config .weierstrass/semgrep-rules/python-invariants.yml --json --error src
wst topos .
WEIERSTRASS_REQUIRE_LEAN=1 wst audit \
  --repo-root . --base-rev HEAD --head-rev HEAD \
  --enforce-dependency-admission --enforce-complexity --enforce-topos \
  --enforce-invariants --enforce-functional --enforce-interfaces \
  --enforce-asymptotic --require-lean --enforce-crosshair \
  --output agent-verification.json
pytest --cov=weierstrass --cov-branch --cov-report=json:.coverage-out/coverage.json tests
wst coverage --repo-root . --export .coverage-out/coverage.json
```

Confirm exit `0`, `"action": "pass"`, `0` findings, `PLATINUM (IDEAL)`, and `100%` branch coverage.
