# OpenSpec 0001: weierstrass Charter

**Maintainer**: `weierstrass-maintainers`  
**Target Quality Medal**: `PLATINUM` (`IDEAL`)

## Problem Statement

Provide a self-verifying meta-template and CLI (`weierstrass`) that enforces trusted-base verification ratchets, `Krv-Labs/topos` `PLATINUM` structural quality, and declarative community project invariants on every human and agentic contribution.

## Non-Goals

- Hosting an online agent orchestration service.
- Replacing deterministic static analysis with LLM code review.
- Accepting unpinned, VCS, or unhashed third-party runtime dependencies.

## Invariants

1. Every file under `src/` and `.github/workflows/scripts/` achieves Topos `PLATINUM` (`IDEAL`).
2. Every method stays within cyclomatic `<= 10` and cognitive `<= 15`.
3. `weierstrass init` produces a new Git repository that passes its unit tests and all offline verification ratchets immediately.
4. Protected governance, interface joints (`src/weierstrass/models.py`, `src/weierstrass/interfaces.py`), proof kernels (`proofs/`), and verification paths require explicit maintainer review and take effect from the next PR's base revision.
5. Domain values inherit frozen Pydantic `InvariantModel` (`extra="forbid"`) with zero raw `@dataclass`, and cross-sectional control, tracing, logging, and verification route through disclosed `Protocol` ports.
6. Every recorded method in `complexity-baseline.json` manifests symbolic time and space bounds verified monotonically by the Lean `4.16.0` kernel.
