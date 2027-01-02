"""Pure symbolic complexity expression parser and Lean manifest renderer."""

from __future__ import annotations

import re
from typing import Any

from returns import result

_ALLOWED_CHARS_RE = re.compile(r'^[\w()\s]+$', re.ASCII)
_TOKEN_RE = re.compile(r'\(|\)|\w+', re.ASCII)
_LINE_COMMENT_RE = re.compile(r'--[^\n]*')
_BLOCK_COMMENT_RE = re.compile(r'/-.*?-/', re.DOTALL)
_FORBIDDEN_KERNEL_RE = re.compile(r'\b(?:sorry|axiom)\b')

_ATOMS: dict[str, tuple[str, tuple[int, int, int]]] = {
    'O1': ('O1', (0, 0, 0)),
    'const': ('O1', (0, 0, 0)),
    'OlogN': ('OlogN', (0, 0, 1)),
    'log': ('OlogN', (0, 0, 1)),
    'ON': ('ON', (0, 1, 0)),
    'linear': ('ON', (0, 1, 0)),
    'ONLogN': ('ONLogN', (0, 1, 1)),
    'nlogn': ('ONLogN', (0, 1, 1)),
    'ON2': ('ON2', (0, 2, 0)),
    'ON3': ('ON3', (0, 3, 0)),
    'OExp': ('OExp', (1, 1, 0)),
    'exp': ('OExp', (1, 1, 0)),
    'OFact': ('OFact', (2, 1, 0)),
    'fact': ('OFact', (2, 1, 0)),
}
_BIN_OPS = {
    'OAdd': 'OAdd',
    'add': 'OAdd',
    'OMul': 'OMul',
    'mul': 'OMul',
    'OMax': 'OMax',
    'max': 'OMax',
}
_ParsedExpr = tuple[tuple[int, int, int], int]
Rank = tuple[int, int, int]
ParsedFour = tuple[
    tuple[str, Rank], tuple[str, Rank], tuple[str, Rank], tuple[str, Rank]
]


def rank_le(left: Rank, right: Rank) -> bool:
    """Return True when growth rank left is dominated by right."""
    return left <= right


def has_forbidden_kernel_tokens(text: str, strip_comments: bool) -> bool:
    """Return True when text contains sorry or axiom tokens."""
    body = (
        _LINE_COMMENT_RE.sub('', _BLOCK_COMMENT_RE.sub('', text))
        if strip_comments
        else text
    )
    return bool(_FORBIDDEN_KERNEL_RE.search(body))


def _combine_bin(op: str, left: Rank, right: Rank) -> Rank:
    if op == 'OMul' and left[0] == 0 and right[0] == 0:
        return (0, left[1] + right[1], left[2] + right[2])
    return right if rank_le(left, right) else left


def _parse_poly(
    tokens: list[str], pos: int, out: list[str]
) -> result.Result[_ParsedExpr, str]:
    if pos + 1 >= len(tokens) or not tokens[pos + 1].isdigit():
        return result.Failure(
            'poly operator requires a non-negative integer degree'
        )
    deg = int(tokens[pos + 1])
    if deg > 12:
        return result.Failure(f'poly degree {deg} exceeds maximum allowed 12')
    out.append(f'(ComplexityExpr.poly {deg})')
    return result.Success(((0, deg, 0), pos + 2))


def _parse_parens(
    tokens: list[str], pos: int, out: list[str]
) -> result.Result[_ParsedExpr, str]:
    inner = _parse_tokens(tokens, pos + 1, out)
    if isinstance(inner, result.Failure):
        return inner
    r_inner, next_pos = inner.unwrap()
    if next_pos >= len(tokens) or tokens[next_pos] != ')':
        return result.Failure(
            'missing closing parenthesis in complexity expression'
        )
    return result.Success((r_inner, next_pos + 1))


def _parse_bin_op(
    tokens: list[str], pos: int, op: str, out: list[str]
) -> result.Result[_ParsedExpr, str]:
    out.append(f'({op} ')
    left = _parse_tokens(tokens, pos + 1, out)
    if isinstance(left, result.Failure):
        return left
    l_rank, p1 = left.unwrap()
    out.append(' ')
    right = _parse_tokens(tokens, p1, out)
    if isinstance(right, result.Failure):
        return right
    r_rank, p2 = right.unwrap()
    out.append(')')
    return result.Success((_combine_bin(op, l_rank, r_rank), p2))


def _parse_tokens(
    tokens: list[str], pos: int, out: list[str]
) -> result.Result[_ParsedExpr, str]:
    if pos >= len(tokens):
        return result.Failure(
            'unexpected end of symbolic complexity expression'
        )
    tok = tokens[pos]
    if tok == '(':
        return _parse_parens(tokens, pos, out)
    if tok in _ATOMS:
        lean_name, rank = _ATOMS[tok]
        out.append(lean_name)
        return result.Success((rank, pos + 1))
    if tok == 'poly':
        return _parse_poly(tokens, pos, out)
    if tok in _BIN_OPS:
        return _parse_bin_op(tokens, pos, _BIN_OPS[tok], out)
    return result.Failure(f'unsupported complexity token: {tok!r}')


def parse_complexity_expr(
    raw: object,
) -> result.Result[tuple[str, Rank], str]:
    """Parse and sanitize a symbolic asymptotic expression into Lean syntax."""
    if not isinstance(raw, str) or not raw.strip():
        return result.Failure(
            'complexity expression must be a non-empty string'
        )
    if not _ALLOWED_CHARS_RE.match(raw):
        return result.Failure(
            f'disallowed characters in complexity expression: {raw!r}'
        )
    tokens = _TOKEN_RE.findall(raw)
    out: list[str] = []
    parsed = _parse_tokens(tokens, 0, out)
    if isinstance(parsed, result.Failure):
        return result.Failure(parsed.failure())
    rank, next_pos = parsed.unwrap()
    if next_pos != len(tokens):
        return result.Failure(
            f'trailing tokens in complexity expression: {raw!r}'
        )
    return result.Success((''.join(out), rank))


def parse_four_exprs(seg: dict[str, Any]) -> result.Result[ParsedFour, str]:
    """Parse time, space, time_threshold, and space_threshold expressions."""
    return parse_complexity_expr(seg.get('time')).bind(
        lambda t_p: parse_complexity_expr(seg.get('space')).bind(
            lambda s_p: parse_complexity_expr(seg.get('time_threshold')).bind(
                lambda tt_p: parse_complexity_expr(
                    seg.get('space_threshold')
                ).map(lambda st_p: (t_p, s_p, tt_p, st_p))
            )
        )
    )


def _append_manifest_row(
    cand_seg: dict[str, Any],
    base_seg: dict[str, Any] | None,
    base_defaults: tuple[str, str],
    rows: tuple[list[str], list[str], list[str]],
) -> result.Result[None, str]:
    seg_rows, rat_rows, thr_rows = rows
    c_res = parse_four_exprs(cand_seg)
    if isinstance(c_res, result.Failure):
        return result.Failure(c_res.failure())
    t_p, s_p, tt_p, st_p = c_res.unwrap()
    seg_rows.append(f'({t_p[0]}, {s_p[0]}, {tt_p[0]}, {st_p[0]})')
    if base_seg is None:
        thr_rows.append(f'({tt_p[0]}, {base_defaults[0]})')
        thr_rows.append(f'({st_p[0]}, {base_defaults[1]})')
        return result.Success(None)
    b_res = parse_four_exprs(base_seg)
    if isinstance(b_res, result.Failure):
        return result.Failure(b_res.failure())
    bt_p, bs_p, btt_p, bst_p = b_res.unwrap()
    rat_rows.append(f'({bt_p[0]}, {t_p[0]}, {bs_p[0]}, {s_p[0]})')
    thr_rows.append(f'({tt_p[0]}, {btt_p[0]})')
    thr_rows.append(f'({st_p[0]}, {bst_p[0]})')
    return result.Success(None)


def _collect_manifest_rows(
    base_segs: dict[str, Any],
    cand_segs: dict[str, Any],
    base_defaults: tuple[str, str],
) -> result.Result[tuple[list[str], list[str], list[str]], str]:
    rows: tuple[list[str], list[str], list[str]] = ([], [], [])
    for key in sorted(cand_segs):
        step = _append_manifest_row(
            cand_segs[key], base_segs.get(key), base_defaults, rows
        )
        if isinstance(step, result.Failure):
            return result.Failure(step.failure())
    return result.Success(rows)


def _chunk_theorems(
    prefix: str, fn_name: str, rows: list[str], size: int = 32
) -> list[str]:
    if not rows:
        return [f'theorem {prefix}_0 : {fn_name} [] = true := rfl']
    return [
        f'theorem {prefix}_{idx // size} : '
        f"{fn_name} [{', '.join(rows[idx : idx + size])}] = true := rfl"
        for idx in range(0, len(rows), size)
    ]


def parse_default_pair(
    cand_data: dict[str, Any], base_data: dict[str, Any] | None
) -> result.Result[ParsedFour, str]:
    """Parse candidate and PR-base default threshold time/space pairs."""
    cand_def = cand_data.get('default_thresholds', {})
    base_def = (base_data or cand_data).get('default_thresholds', {})
    return parse_complexity_expr(cand_def.get('time')).bind(
        lambda cd_t: parse_complexity_expr(cand_def.get('space')).bind(
            lambda cd_s: parse_complexity_expr(base_def.get('time')).bind(
                lambda bd_t: parse_complexity_expr(base_def.get('space')).map(
                    lambda bd_s: (cd_t, cd_s, bd_t, bd_s)
                )
            )
        )
    )


def render_lean_manifest(
    base_data: dict[str, Any] | None,
    cand_data: dict[str, Any],
) -> result.Result[str, str]:
    """Render a chunked Lean 4 proof manifest asserting every bound."""
    parsed_defs = parse_default_pair(cand_data, base_data)
    if isinstance(parsed_defs, result.Failure):
        return result.Failure(parsed_defs.failure())
    cd_t, cd_s, bd_t, bd_s = parsed_defs.unwrap()
    rows_res = _collect_manifest_rows(
        (base_data or {}).get('segments', {}),
        cand_data.get('segments', {}),
        (bd_t[0], bd_s[0]),
    )
    if isinstance(rows_res, result.Failure):
        return result.Failure(rows_res.failure())
    seg_rows, rat_rows, thr_rows = rows_res.unwrap()
    lines = [
        'import TimeSpace.Asymptotic',
        'open TimeSpace.Asymptotic',
        f'theorem default_time_ratchet : le {cd_t[0]} {bd_t[0]} = true := rfl',
        (
            f'theorem default_space_ratchet : '
            f'le {cd_s[0]} {bd_s[0]} = true := rfl'
        ),
        *_chunk_theorems('segments_ok', 'allSegmentsOk', seg_rows),
        *_chunk_theorems('ratchets_ok', 'allRatchetsOk', rat_rows),
        *_chunk_theorems('thresholds_ok', 'allThresholdsOk', thr_rows),
    ]
    return result.Success('\n'.join(lines) + '\n')
