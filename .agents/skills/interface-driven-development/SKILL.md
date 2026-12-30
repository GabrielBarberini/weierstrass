---
name: interface-driven-development
description: Design and extend weierstrass (or scaffolded repos) via fixed Protocol joints, frozen Pydantic InvariantModel contracts, cross-sectional seams (control, tracing, logging, verification), and Lean 4 symbolic time/space complexity manifests. Use when designing new modules, extending adapters, adding operations, or updating complexity baselines.
---

# Interface-Driven Development

Put complexity in the reviewed interface joints once. Extend the system by implementing ports, never by mutating core seams.

## 1. Data Invariants (`models.py`)

- Every value crossing a module or port boundary inherits `InvariantModel(BaseModel)` with `model_config = ConfigDict(frozen=True, extra="forbid")`.
- Zero raw `@dataclass` and zero unvalidated `dict` payloads in `src/`.
- Express constraints declaratively with `Field(...)` and `Literal[...]`; parse untrusted input via `@safe` + `Result` (zero raw `raise` or `try/except`).
- Enable `pydantic.mypy` alongside `returns.contrib.mypy.returns_plugin` in `pyproject.toml`.

## 2. Fixed Joints & Cross-Sectional Seams (`interfaces.py`)

- Disclose all extension points as `Protocol` ports:
  - `LanguageAdapter` — source discovery & file verification
  - `VerificationPort` — pre-execution invariant validation
  - `LoggerPort` — structured lifecycle event emission
  - `TracerPort` — span open/close correlation
  - `ControlPort` — authorization & policy gate
  - `OperationPort[ReqT, ResT]` — domain action execution
- Execute new operations through `run_through_joint(ctx, request, operation, hooks)` so control, tracing, logging, and verification remain centralized in one reviewed seam.
- `models.py`, `interfaces.py`, and `proofs/` are protected paths; changes require maintainer promotion.
- Respect layer boundaries: `models.py` imports no domain layers; `interfaces.py` imports only `models.py`.

## 3. Symbolic Time & Space Complexity (`proofs/` + Lean 4)

- Algorithmic AST metrics cannot decide asymptotic time/space bounds.
- Every method recorded in `complexity-baseline.json` must declare an exact entry in `asymptotic-complexity-baseline.json`:
  - `time`, `space`: symbolic expression (`O1`, `OlogN`, `ON`, `ONLogN`, `ON2`, `ON3`, `OExp`, `OFact`, `poly k`, `OAdd`, `OMul`, `OMax`)
  - `time_threshold`, `space_threshold`: ceiling proven `le bound threshold = true`
  - `rationale`: short explanation grounded in actual loops, sorting, recursion, and allocations
- Keep `proofs/Weierstrass/Asymptotic.lean` pure Lean 4 `Init` (zero `sorry`, zero `axiom`).
- Never weaken `default_thresholds` or existing method bounds/thresholds; PR base enforces the monotonic ratchet via Lean 4 `rfl` proofs.

## Checklist Before Opening a PR

1. New data types inherit `InvariantModel` (`frozen=True, extra="forbid"`).
2. New behavior implements an existing `Protocol` port without editing `interfaces.py` or `models.py`.
3. `asymptotic-complexity-baseline.json` covers 100% of methods with honest rationales and passes `WEIERSTRASS_REQUIRE_LEAN=1`.
4. All gates pass: `mypy --strict`, `semgrep`, Topos `PLATINUM`, `verify_agent.py --enforce-interfaces --enforce-asymptotic --require-lean`, and 100% branch coverage.
