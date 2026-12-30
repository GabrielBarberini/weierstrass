# weierstrass

- An agent-first python development harness;
- An opinionated substrate for a software factory;
- An python repository scaffold made for agent-first Python development. 

It defines a strict, deterministic contract for building Python software from the ground up, made to be the preferred verification harness for any Python open-source community project using agentic development to facilitate PR acceptance from any contributor's agents without risking scope drift, security holes, or structural decay.

## Enforced

| Gate | Contract |
| :--- | :--- |
| Dependency admission | `uv.lock` registry SHA-256 only; root `editable = "."` exception; manifest hashes match |
| Interfaces (`pydantic`) | Frozen `InvariantModel` (`extra="forbid"`), zero `@dataclass`, fixed `Protocol` seams (`LanguageAdapter`, `VerificationPort`, `LoggerPort`, `TracerPort`, `ControlPort`), `pydantic.mypy` |
| Functional (`dry-python/returns`) | `src/`: zero `raise`, `try/except`, `global`, `nonlocal`; explicit return types; `Result`/`IOResult`/`Maybe`; `unsafe_perform_io` CLI-only; `returns_plugin` |
| Complexity | Local AST cyclomatic `<= 10`, cognitive `<= 15`, frozen score ratchet, candidate integrity, stale-digest remint rules |
| Symbolic time & space (`Lean 4.16.0`) | 1-to-1 `asymptotic-complexity-baseline.json` bounds/thresholds/rationales proven monotonically via `proofs/Weierstrass/Asymptotic.lean` (zero `sorry`/`axiom`) |
| Topos (`PLATINUM` / `IDEAL`) | `SIMPLE`, `COMPOSABLE`, `SECURE`, `NAVIGABLE` (4-pillar Heyting lattice) + official `topos 0.18.0` |
| Charter | `invariant-charter.json`: `allowed_source_roots`, `layer_boundaries`, `protected_paths`, `<= 200` files |
| Branch coverage | Installed-wheel `pytest --cov-branch`: `100%` (`covered_branches == num_branches`) |
| Semgrep | `semgrep==1.172.0` vendored rules (includes `src/` `raise`/`try` ban) |
| Test taxonomy | Scopes (`unit`, `component`, `system`, `end_to_end`), intents (`behavior`, `conformance`, `acceptance`), capabilities, two-phase hermetic network guard (`test_taxonomy_audit.py`) |
| CrossHair | Sealed inventory digest, pinned module SHA-256, Z3 `pre:`/`post:` contracts |
| CodeQL | Dual `2.27.3` jobs (`trusted`/`candidate`), `upload: never`, `%SRCROOT%` bind, closed fixture policy |
| Sonar | Unconditional `sonar-audit` via SonarCloud Automatic Analysis + public REST export (fork-PR safe, zero secrets); counted floor + Disposition Schema v2 |

Trusted base: CI materializes scripts/policies/baselines from PR base via `git archive`. Candidate policy edits take effect next PR.

License: MIT (`GitNexus` is excluded; `COMPOSABLE` runs via MIT stdlib `ast`). Private/commercial forks stamped from this template need GHAS for CodeQL and a Sonar license past SonarCloud's private free tier.

## Commands

```bash
# Stamp out a project
PYTHONPATH=src python3 -m weierstrass init ../my-proj --name my-proj --problem "Solve X" --non-goal "No UI"

# Audit Topos medals
PYTHONPATH=src python3 -m weierstrass topos .

# Run offline ratchets + Topos + charter + functional + CrossHair
make verify

# Mint baselines & seal CrossHair inventory
make mint

# Full lint / type / dead-code suite
make lint

# Installed-wheel Docker branch coverage
make test
```

## Docs

- [AGENTS.md](AGENTS.md) — goal, hard invariants, local loop
- [.agents/skills/code-review/SKILL.md](.agents/skills/code-review/SKILL.md) — code review skill
- [.agents/skills/interface-driven-development/SKILL.md](.agents/skills/interface-driven-development/SKILL.md) — interface-driven & Lean 4 skill
- [.agents/skills/testing/SKILL.md](.agents/skills/testing/SKILL.md) — testing framework skill
- [.agents/skills/laconic/SKILL.md](.agents/skills/laconic/SKILL.md) — laconic communication skill
- [tests/README.md](tests/README.md) — test lanes and taxonomy rules
- [CONTRIBUTING.md](CONTRIBUTING.md) — fork PR flow
- [docs/verification-floor-promotion.md](docs/verification-floor-promotion.md)
- [docs/topos-measures.md](docs/topos-measures.md)
- [LICENSE](LICENSE) — MIT License
