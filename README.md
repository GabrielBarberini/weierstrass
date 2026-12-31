<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/GabrielBarberini/weierstrass/main/assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/GabrielBarberini/weierstrass/main/assets/logo-light.svg" />
    <img alt="weierstrass" src="https://raw.githubusercontent.com/GabrielBarberini/weierstrass/main/assets/logo.svg" width="128" />
  </picture>
</p>

[![PyPI](https://img.shields.io/pypi/v/weierstrass)](https://pypi.org/project/weierstrass/) [![codecov](https://codecov.io/github/GabrielBarberini/weierstrass/graph/badge.svg?token=LSDSH2AF5I)](https://codecov.io/github/GabrielBarberini/weierstrass) [![Ask DeepWiki](https://img.shields.io/badge/Ask-DeepWiki-0284C7)](https://deepwiki.com/GabrielBarberini/weierstrass/1.1-getting-started-and-local-workflow)

# weierstrass

- An agent-first python development harness;
- An opinionated substrate for a software factory;
- A python repository scaffold made for agent-first Python development. 

It defines a strict, deterministic contract for building Python software from the ground up, meant to reduce risk of scope drift, security holes and structural decay of Python projects maintained by agents.

## Enforced

| Gate | Contract |
| :--- | :--- |
| Dependencies | `uv.lock` registry SHA-256 only; root `editable = "."`; manifest hashes locked |
| Interfaces | Frozen Pydantic `InvariantModel` (`extra="forbid"`); zero `@dataclass`; `Protocol` ports; `pydantic.mypy` |
| Functional | `src/`: zero `raise`, `try`, `global`, `nonlocal`; `returns` (`Result`, `IOResult`, `Maybe`); `unsafe_perform_io` CLI-only; `returns_plugin` |
| Complexity | Cyclomatic `<= 10`; cognitive `<= 15`; frozen ratchet; stale-digest remint |
| Time & space | `asymptotic-complexity-baseline.json` proven via Lean `4.16.0` ([Asymptotic.lean](https://github.com/GabrielBarberini/weierstrass/blob/main/proofs/TimeSpace/Asymptotic.lean), zero `sorry`/`axiom`) |
| Topos | `PLATINUM` (`IDEAL`) across `SIMPLE`, `COMPOSABLE`, `SECURE`, `NAVIGABLE`; `topos 0.18.0` |
| Charter | `.weierstrass/invariant-charter.json`: roots, layer boundaries, protected paths, `<= 200` files |
| Coverage | Installed-wheel `pytest --cov-branch`: `100%` branches; Codecov |
| Semgrep | `semgrep==1.172.0` container; vendored rules |
| Tests | Scopes, intents, capabilities; hermetic network guard (`test_taxonomy_audit.py`) |
| CrossHair | Sealed inventory digest; module SHA-256; Z3 contracts |
| CodeQL | `2.27.3` trusted + candidate; `upload: never`; `%SRCROOT%` bind; closed fixtures |
| Sonar | SonarCloud Automatic Analysis + public REST export; floor v2 |

CI installs `weierstrass` and reads `.weierstrass/` baselines from PR base via `git archive`. Policy edits apply next PR.

MIT licensed. Private forks need GHAS for CodeQL and paid SonarCloud or self-hosted SonarQube Community Build past the free tier.

## Commands

```bash
pip install weierstrass   # or: uvx --from weierstrass wst init ./proj
wst init ./proj --goal "Solve X" --non-goal "No UI"
wst topos .   # Heyting medals
wst audit --repo-root . --base-rev HEAD --head-rev HEAD --enforce-topos
wst mint --repo-root .    # baselines and CrossHair seal
make format   # black, ruff --fix
make lint     # black, ruff, flake8, pylint, mypy, vulture
make test     # Docker wheel branch coverage
```

## Docs

- Governance: [AGENTS.md](https://github.com/GabrielBarberini/weierstrass/blob/main/AGENTS.md), [CONTRIBUTING.md](https://github.com/GabrielBarberini/weierstrass/blob/main/CONTRIBUTING.md), [LICENSE](https://github.com/GabrielBarberini/weierstrass/blob/main/LICENSE)
- Reference: [architecture.md](https://github.com/GabrielBarberini/weierstrass/blob/main/docs/architecture.md), [tests/README.md](https://github.com/GabrielBarberini/weierstrass/blob/main/tests/README.md), [topos-measures.md](https://github.com/GabrielBarberini/weierstrass/blob/main/docs/topos-measures.md), [verification-floor-promotion.md](https://github.com/GabrielBarberini/weierstrass/blob/main/docs/verification-floor-promotion.md)
- Skills: [code-review](https://github.com/GabrielBarberini/weierstrass/blob/main/.agents/skills/code-review/SKILL.md), [interface-driven-development](https://github.com/GabrielBarberini/weierstrass/blob/main/.agents/skills/interface-driven-development/SKILL.md), [testing](https://github.com/GabrielBarberini/weierstrass/blob/main/.agents/skills/testing/SKILL.md), [laconic](https://github.com/GabrielBarberini/weierstrass/blob/main/.agents/skills/laconic/SKILL.md)
