# Topos Structural Measures & Heyting Lattice

`weierstrass` integrates the complete **`Krv-Labs/topos`** structural verification system both via official pinned CLI/MCP (`topos==0.18.0`, `topos-mcp==0.15.0`) and a zero-dependency stdlib Python implementation in `.github/workflows/scripts/agent_verification/topos_*.py`.

## The Four Independent Pillars

| Pillar | Floor | Exact Raw Gate ($\Phi_i$) | Advisory Metrics |
| :--- | :--- | :--- | :--- |
| `SIMPLE` | `0.40` | `max_func <= 10` AND `ast.entropy` in `[0.20, 0.80]` | `cfg.cyclomatic`, `cfg.nesting_depth` |
| `COMPOSABLE` | `0.80` | `mdg.fan_out <= 10` | `mdg.fan_in`, `mdg.instability` |
| `SECURE` | `1.00` | `cpg.dangerous_calls == 0` AND `cpg.taint_flows == 0` | finding locations |
| `NAVIGABLE` | `0.40` | `max_function_divergence <= 10.0` (cap `12.0`) | per-function SCD |

## Exact `NAVIGABLE` Formula

$$
\mathrm{SCD}(f) = \sum_{u \in f} \mathrm{depth}(u) \cdot \ln(1 + \mathrm{fanout}(u))
$$

Computed over explicit scope-opening blocks (excluding expression-level ternaries and boolean operators). Leaf scopes contribute $\ln(1) = 0$, so flat functions always score `0.0`.

## 16-Element Free Heyting Algebra & Quality Medals

Each pillar yields an independent bit (`SIMPLE=1`, `COMPOSABLE=2`, `SECURE=4`, `NAVIGABLE=8`). The 4-bit mask indexes a 16-element lattice:

- **`PLATINUM`** (4/4): `IDEAL`
- **`GOLD`** (3/4): `SIMPLE_COMPOSABLE_SECURE`, `SIMPLE_COMPOSABLE_NAVIGABLE`, `SIMPLE_SECURE_NAVIGABLE`, `COMPOSABLE_SECURE_NAVIGABLE`
- **`SILVER`** (2/4): 6 pairwise combinations
- **`BRONZE`** (1/4): `SIMPLE`, `COMPOSABLE`, `SECURE`, `NAVIGABLE`
- **`SLOP`** (0/4 or parse error): `SLOP`

The project-level verdict is the **Heyting meet** across all evaluated files, so one failing file pulls the entire project out of `PLATINUM`.

## Relational Measures

- **Topological Drift (`topos compare` equivalent)**: `compute_uast_drift` computes UAST 3-gram multiset distance in `[0.0, 1.0]`.
- **Structural Test Coverage (`topos coverage` equivalent)**: `compute_bipartite_coverage` maps public declarations in `src/` to symbol references across `tests/`.

## Licensing & Zero Non-Commercial Dependencies

Official `topos 0.18.0` runs with `--no-composable` (BSD-3-Clause) so PolyForm Noncommercial `GitNexus` is never required or invoked. MIT-licensed `.github/workflows/scripts/agent_verification/topos_graph.py` (`build_repo_mdg`) computes the Python Module Dependency Graph natively via stdlib `ast` and enforces `COMPOSABLE` (`mdg.fan_out <= 10`) on every commit and PR.
