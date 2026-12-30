# Tests

Tests declare four independent dimensions: technical scope, intended proof,
operating mode, and runtime capabilities. The canonical rules live in
[.agents/skills/testing/SKILL.md](../.agents/skills/testing/SKILL.md).

## Layout — Technical Scope

- `tests/unit/` — in-memory behavior. May load inert input, never assembles
  the application or leaves the process (`subprocess`, `socket`, `git` forbidden).
- `tests/integration/component/` — one focused collaboration or boundary:
  checked-in artifact contracts, real Git repositories, subprocess gates,
  Lean 4 kernel proofs, or taxonomy self-audits.
- `tests/integration/system/` — broadly assembled CLI workflows entered
  through the supported `weierstrass` surface.
- `tests/end_to_end/` — reserved for complete owned journeys.
- `tests/support/` — category-neutral helpers, capability declarations, and
  the static taxonomy checker. Production modules never import them.

Intended proof (`behavior`, `conformance`, `acceptance`) and runtime capabilities
(`filesystem`, `subprocess`, `git`, `socket`, `lean`) are declared as pytest
markers (module `pytestmark`, callable decorator, or `@declares(...)` on a
fixture provider). Hermetic is the default operating mode; `deployed` and `live`
require explicit markers and are excluded by default.

## Lanes

```bash
make test-unit        # in-memory behavior, fastest feedback
make test-component   # focused boundary and contract suites
make test-system      # assembled CLI workflows
make test-acceptance  # acceptance intent across scopes
make test-audit       # taxonomy checker and network-guard proofs
make test-fast        # unit + component hermetic lane
make test-hermetic    # default full hermetic lane
make test             # Docker installed-wheel branch coverage gate
```

## Rules

- Remote network access and DNS resolution fail before contact during both
  collection and execution. `live` tests are exempt; `deployed` tests may
  reach only hosts listed in `WEIERSTRASS_DEPLOYED_ENDPOINTS`.
- `tests/integration/component/test_taxonomy_audit.py` enforces scope,
  markers, capabilities, and documentation contracts;
  `test_taxonomy_checker.py` verifies the checker itself; and
  `test_collection_network_guard.py` proves import-time network blocking.
- Installed-wheel branch coverage must remain `100%`
  (`covered_branches == num_branches`).
