"""Symbolic time and space complexity gate backed by the Lean 4 kernel."""

from __future__ import annotations

import os
import re
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from returns import io, result

from . import evidence, git_base

LeanRunner = Callable[[Path, str, str], io.IOResult[tuple[bool, str], str]]

_ALLOWED_CHARS_RE = re.compile(r'^[\w()\s]+$', re.ASCII)
_TOKEN_RE = re.compile(r'\(|\)|\w+', re.ASCII)
_BASELINE_FILE = 'asymptotic-complexity-baseline.json'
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
_ParsedExpr = tuple[str, tuple[int, int, int], int]


def rank_le(left: tuple[int, int, int], right: tuple[int, int, int]) -> bool:
    """Return True when growth rank left is dominated by right."""
    return left <= right


def _combine_bin(
    op: str, left: tuple[int, int, int], right: tuple[int, int, int]
) -> tuple[int, int, int]:
    if op == 'OMul' and left[0] == 0 and right[0] == 0:
        return (0, left[1] + right[1], left[2] + right[2])
    return right if rank_le(left, right) else left


def _parse_poly(
    tokens: list[str], pos: int
) -> result.Result[_ParsedExpr, str]:
    if pos + 1 >= len(tokens) or not tokens[pos + 1].isdigit():
        return result.Failure(
            'poly operator requires a non-negative integer degree'
        )
    deg = int(tokens[pos + 1])
    if deg > 12:
        return result.Failure(f'poly degree {deg} exceeds maximum allowed 12')
    return result.Success(
        (f'(ComplexityExpr.poly {deg})', (0, deg, 0), pos + 2)
    )


def _parse_parens(
    tokens: list[str], pos: int
) -> result.Result[_ParsedExpr, str]:
    inner = _parse_tokens(tokens, pos + 1)
    if isinstance(inner, result.Failure):
        return inner
    lean_inner, r_inner, next_pos = inner.unwrap()
    if next_pos >= len(tokens) or tokens[next_pos] != ')':
        return result.Failure(
            'missing closing parenthesis in complexity expression'
        )
    return result.Success((lean_inner, r_inner, next_pos + 1))


def _parse_bin_op(
    tokens: list[str], pos: int, op: str
) -> result.Result[_ParsedExpr, str]:
    left = _parse_tokens(tokens, pos + 1)
    if isinstance(left, result.Failure):
        return left
    l_lean, l_rank, p1 = left.unwrap()
    right = _parse_tokens(tokens, p1)
    if isinstance(right, result.Failure):
        return right
    r_lean, r_rank, p2 = right.unwrap()
    return result.Success(
        (f'({op} {l_lean} {r_lean})', _combine_bin(op, l_rank, r_rank), p2)
    )


def _parse_tokens(
    tokens: list[str], pos: int
) -> result.Result[_ParsedExpr, str]:
    if pos >= len(tokens):
        return result.Failure(
            'unexpected end of symbolic complexity expression'
        )
    tok = tokens[pos]
    if tok == '(':
        return _parse_parens(tokens, pos)
    if tok in _ATOMS:
        lean_name, rank = _ATOMS[tok]
        return result.Success((lean_name, rank, pos + 1))
    if tok == 'poly':
        return _parse_poly(tokens, pos)
    if tok in _BIN_OPS:
        return _parse_bin_op(tokens, pos, _BIN_OPS[tok])
    return result.Failure(f'unsupported complexity token: {tok!r}')


def parse_complexity_expr(
    raw: object,
) -> result.Result[tuple[str, tuple[int, int, int]], str]:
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
    parsed = _parse_tokens(tokens, 0)
    if isinstance(parsed, result.Failure):
        return result.Failure(parsed.failure())
    lean_expr, rank, next_pos = parsed.unwrap()
    if next_pos != len(tokens):
        return result.Failure(
            f'trailing tokens in complexity expression: {raw!r}'
        )
    return result.Success((lean_expr, rank))


def find_lean_binary() -> str | None:
    """Locate the Lean 4 kernel binary via LEAN_BIN, PATH, or user install."""
    env_bin = os.environ.get('LEAN_BIN', '').strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    on_path = shutil.which('lean')
    if on_path:
        return on_path
    local_bin = Path.home() / '.local/bin/lean'
    return str(local_bin) if local_bin.is_file() else None


def check_kernel_clean(
    repo_root: Path, kernel_rel: str
) -> io.IOResult[str | None, str]:
    """Ensure the Lean kernel file exists without sorry or axiom."""
    kernel_path = repo_root / kernel_rel
    if not kernel_path.is_file():
        return io.IOSuccess(f'missing Lean proof kernel: {kernel_rel}')

    def _inspect(raw: bytes) -> str | None:
        text = raw.decode('utf-8')
        stripped = _LINE_COMMENT_RE.sub('', _BLOCK_COMMENT_RE.sub('', text))
        if _FORBIDDEN_KERNEL_RE.search(stripped):
            return f'Lean kernel {kernel_rel} must not contain sorry or axiom'
        return None

    return evidence.read_bytes_io(kernel_path).map(_inspect)


def _parse_four_exprs(
    seg: dict[str, Any],
) -> result.Result[
    tuple[
        tuple[str, tuple[int, int, int]],
        tuple[str, tuple[int, int, int]],
        tuple[str, tuple[int, int, int]],
        tuple[str, tuple[int, int, int]],
    ],
    str,
]:
    return parse_complexity_expr(seg.get('time')).bind(
        lambda t_p: parse_complexity_expr(seg.get('space')).bind(
            lambda s_p: parse_complexity_expr(seg.get('time_threshold')).bind(
                lambda tt_p: parse_complexity_expr(
                    seg.get('space_threshold')
                ).map(lambda st_p: (t_p, s_p, tt_p, st_p))
            )
        )
    )


def _collect_manifest_rows(
    base_segs: dict[str, Any],
    cand_segs: dict[str, Any],
    base_defaults: tuple[str, str],
) -> result.Result[tuple[list[str], list[str], list[str]], str]:
    seg_rows: list[str] = []
    rat_rows: list[str] = []
    thr_rows: list[str] = []
    for key in sorted(cand_segs):
        c_res = _parse_four_exprs(cand_segs[key])
        if isinstance(c_res, result.Failure):
            return result.Failure(c_res.failure())
        t_p, s_p, tt_p, st_p = c_res.unwrap()
        seg_rows.append(f'({t_p[0]}, {s_p[0]}, {tt_p[0]}, {st_p[0]})')
        base_seg = base_segs.get(key)
        if base_seg is None:
            thr_rows.append(f'({tt_p[0]}, {base_defaults[0]})')
            thr_rows.append(f'({st_p[0]}, {base_defaults[1]})')
            continue
        b_res = _parse_four_exprs(base_seg)
        if isinstance(b_res, result.Failure):
            return result.Failure(b_res.failure())
        bt_p, bs_p, btt_p, bst_p = b_res.unwrap()
        rat_rows.append(f'({bt_p[0]}, {t_p[0]}, {bs_p[0]}, {s_p[0]})')
        thr_rows.append(f'({tt_p[0]}, {btt_p[0]})')
        thr_rows.append(f'({st_p[0]}, {bst_p[0]})')
    return result.Success((seg_rows, rat_rows, thr_rows))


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


def render_lean_manifest(
    base_data: dict[str, Any] | None,
    cand_data: dict[str, Any],
) -> result.Result[str, str]:
    """Render a chunked Lean 4 proof manifest asserting every bound."""
    cand_def = cand_data.get('default_thresholds', {})
    base_def = (base_data or cand_data).get('default_thresholds', {})
    parsed_defs = parse_complexity_expr(cand_def.get('time')).bind(
        lambda cd_t: parse_complexity_expr(cand_def.get('space')).bind(
            lambda cd_s: parse_complexity_expr(base_def.get('time')).bind(
                lambda bd_t: parse_complexity_expr(base_def.get('space')).map(
                    lambda bd_s: (cd_t[0], cd_s[0], bd_t[0], bd_s[0])
                )
            )
        )
    )
    if isinstance(parsed_defs, result.Failure):
        return result.Failure(parsed_defs.failure())
    cd_t, cd_s, bd_t, bd_s = parsed_defs.unwrap()
    rows_res = _collect_manifest_rows(
        (base_data or {}).get('segments', {}),
        cand_data.get('segments', {}),
        (bd_t, bd_s),
    )
    if isinstance(rows_res, result.Failure):
        return result.Failure(rows_res.failure())
    seg_rows, rat_rows, thr_rows = rows_res.unwrap()
    lines = [
        'import TimeSpace.Asymptotic',
        'open TimeSpace.Asymptotic',
        f'theorem default_time_ratchet : le {cd_t} {bd_t} = true := rfl',
        f'theorem default_space_ratchet : le {cd_s} {bd_s} = true := rfl',
        *_chunk_theorems('segments_ok', 'allSegmentsOk', seg_rows),
        *_chunk_theorems('ratchets_ok', 'allRatchetsOk', rat_rows),
        *_chunk_theorems('thresholds_ok', 'allThresholdsOk', thr_rows),
    ]
    return result.Success('\n'.join(lines) + '\n')


def _compile_and_check_lean(
    lean_bin: str, repo_root: Path, kernel_rel: str, manifest_text: str
) -> io.IOResult[tuple[bool, str], str]:
    kernel_path = repo_root / kernel_rel
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        pkg_dir = tmp_dir / 'TimeSpace'
        pkg_dir.mkdir(parents=True)
        olean = pkg_dir / 'Asymptotic.olean'
        build_res = git_base.run_command(
            [lean_bin, '-o', str(olean), str(kernel_path)], cwd=repo_root
        )
        return build_res.bind(
            lambda proc: (
                io.IOSuccess(
                    (
                        False,
                        'Lean kernel compile failed: '
                        + (proc.stderr + proc.stdout)
                        .decode('utf-8', errors='replace')
                        .strip(),
                    )
                )
                if proc.returncode != 0
                else _run_lean_manifest(lean_bin, tmp_dir, manifest_text)
            )
        )


def _run_lean_manifest(
    lean_bin: str, tmp_dir: Path, manifest_text: str
) -> io.IOResult[tuple[bool, str], str]:
    manifest = tmp_dir / 'VerifyManifest.lean'
    manifest.write_text(manifest_text, encoding='utf-8')
    return git_base.run_command([lean_bin, '--print-libdir']).bind(
        lambda lib_proc: _exec_lean_verify(
            lean_bin, tmp_dir, manifest, lib_proc.stdout
        )
    )


def _exec_lean_verify(
    lean_bin: str, tmp_dir: Path, manifest: Path, lib_stdout: bytes
) -> io.IOResult[tuple[bool, str], str]:
    libdir = lib_stdout.decode('utf-8', errors='replace').strip()
    lean_path = f'{tmp_dir}{os.pathsep}{libdir}' if libdir else str(tmp_dir)
    env = {**os.environ, 'LEAN_PATH': lean_path}
    return git_base.run_command(
        [lean_bin, str(manifest)], cwd=tmp_dir, env=env
    ).map(
        lambda proc: _interpret_lean_result(
            proc.returncode, proc.stderr + proc.stdout
        )
    )


def _interpret_lean_result(code: int, raw: bytes) -> tuple[bool, str]:
    out = raw.decode('utf-8', errors='replace').strip()
    if code != 0 or _FORBIDDEN_KERNEL_RE.search(out):
        return False, f'Lean proof verification failed: {out}'
    return True, 'ok'


def default_lean_runner(
    repo_root: Path, kernel_rel: str, manifest_text: str
) -> io.IOResult[tuple[bool, str], str]:
    """Compile TimeSpace.Asymptotic and verify manifest_text with Lean 4."""
    lean_bin = find_lean_binary()
    if lean_bin is None:
        return io.IOSuccess((False, 'lean kernel binary not found'))
    return _compile_and_check_lean(
        lean_bin, repo_root, kernel_rel, manifest_text
    )


def _check_segment_ratchet(
    repo_root: Path,
    key: str,
    ranks: tuple[
        tuple[int, int, int],
        tuple[int, int, int],
        tuple[int, int, int],
        tuple[int, int, int],
    ],
    base_seg: dict[str, Any] | None,
    base_defaults: tuple[tuple[int, int, int], tuple[int, int, int]],
) -> list[dict[str, str]]:
    t_rank, s_rank, tt_rank, st_rank = ranks
    if base_seg is None:
        if not rank_le(tt_rank, base_defaults[0]) or not rank_le(
            st_rank, base_defaults[1]
        ):
            return [
                evidence.make_finding(
                    'asymptotic',
                    key,
                    'new segment threshold exceeds PR-base default',
                    repo_root,
                )
            ]
        return []
    parsed_b = _parse_four_exprs(base_seg)
    if isinstance(parsed_b, result.Failure):
        return [
            evidence.make_finding(
                'asymptotic', key, parsed_b.failure(), repo_root
            )
        ]
    bt_p, bs_p, btt_p, bst_p = parsed_b.unwrap()
    findings: list[dict[str, str]] = []
    if not rank_le(t_rank, bt_p[1]) or not rank_le(tt_rank, btt_p[1]):
        findings.append(
            evidence.make_finding(
                'asymptotic', key, 'time regression vs PR base', repo_root
            )
        )
    if not rank_le(s_rank, bs_p[1]) or not rank_le(st_rank, bst_p[1]):
        findings.append(
            evidence.make_finding(
                'asymptotic', key, 'space regression vs PR base', repo_root
            )
        )
    return findings


def _check_segment_entry(
    repo_root: Path,
    key: str,
    seg: Any,
    base_seg: dict[str, Any] | None,
    base_defaults: tuple[tuple[int, int, int], tuple[int, int, int]],
) -> list[dict[str, str]]:
    if not isinstance(seg, dict):
        return [
            evidence.make_finding(
                'asymptotic', key, 'segment must be a JSON object', repo_root
            )
        ]
    findings: list[dict[str, str]] = []
    rationale = seg.get('rationale')
    if not isinstance(rationale, str) or not rationale.strip():
        findings.append(
            evidence.make_finding(
                'asymptotic', key, 'missing rationale', repo_root
            )
        )
    parsed = _parse_four_exprs(seg)
    if isinstance(parsed, result.Failure):
        return [
            *findings,
            evidence.make_finding(
                'asymptotic', key, parsed.failure(), repo_root
            ),
        ]
    t_p, s_p, tt_p, st_p = parsed.unwrap()
    if not rank_le(t_p[1], tt_p[1]):
        findings.append(
            evidence.make_finding(
                'asymptotic', key, 'time exceeds time_threshold', repo_root
            )
        )
    if not rank_le(s_p[1], st_p[1]):
        findings.append(
            evidence.make_finding(
                'asymptotic', key, 'space exceeds space_threshold', repo_root
            )
        )
    ranks = (t_p[1], s_p[1], tt_p[1], st_p[1])
    findings.extend(
        _check_segment_ratchet(repo_root, key, ranks, base_seg, base_defaults)
    )
    return findings


def _check_defaults_and_keys(
    repo_root: Path,
    base_data: dict[str, Any] | None,
    cand_data: dict[str, Any],
    head_methods: dict[str, Any],
    head_digest: str,
) -> tuple[
    list[dict[str, str]],
    tuple[tuple[int, int, int], tuple[int, int, int]] | None,
]:
    findings: list[dict[str, str]] = []
    if cand_data.get('source_digest') != head_digest:
        findings.append(
            evidence.make_finding(
                'asymptotic',
                _BASELINE_FILE,
                'candidate source_digest does not match HEAD Python tree',
                repo_root,
            )
        )
    cand_segs = cand_data.get('segments')
    if not isinstance(cand_segs, dict):
        return [
            *findings,
            evidence.make_finding(
                'asymptotic',
                _BASELINE_FILE,
                'segments must be a dict',
                repo_root,
            ),
        ], None
    for key in sorted(set(head_methods) - set(cand_segs)):
        findings.append(
            evidence.make_finding(
                'asymptotic',
                key,
                'missing symbolic time/space bound',
                repo_root,
            )
        )
    for key in sorted(set(cand_segs) - set(head_methods)):
        findings.append(
            evidence.make_finding(
                'asymptotic',
                key,
                'stale symbolic bound not in HEAD',
                repo_root,
            )
        )
    cd = cand_data.get('default_thresholds', {})
    bd = (base_data or cand_data).get('default_thresholds', {})
    defs = parse_complexity_expr(cd.get('time')).bind(
        lambda cdt: parse_complexity_expr(cd.get('space')).bind(
            lambda cds: parse_complexity_expr(bd.get('time')).bind(
                lambda bdt: parse_complexity_expr(bd.get('space')).map(
                    lambda bds: (cdt[1], cds[1], bdt[1], bds[1])
                )
            )
        )
    )
    if isinstance(defs, result.Failure):
        return [
            *findings,
            evidence.make_finding(
                'asymptotic', 'default_thresholds', defs.failure(), repo_root
            ),
        ], None
    cdt, cds, bdt, bds = defs.unwrap()
    if not rank_le(cdt, bdt) or not rank_le(cds, bds):
        findings.append(
            evidence.make_finding(
                'asymptotic',
                'default_thresholds',
                'default threshold weakened vs PR base',
                repo_root,
            )
        )
    return findings, (bdt, bds)


def _run_lean_stage(
    repo_root: Path,
    base_data: dict[str, Any] | None,
    cand_data: dict[str, Any],
    kernel_rel: str,
    require_lean: bool,
    lean_runner: LeanRunner | None,
    meta: dict[str, Any],
) -> io.IOResult[tuple[str, list[dict[str, str]], dict[str, Any]], str]:
    want_lean = (
        require_lean or os.environ.get('WEIERSTRASS_REQUIRE_LEAN') == '1'
    )
    if lean_runner is None and find_lean_binary() is None:
        if want_lean:
            return io.IOSuccess(
                (
                    'fail',
                    [
                        evidence.make_finding(
                            'asymptotic',
                            kernel_rel,
                            'lean kernel required but not found',
                            repo_root,
                        )
                    ],
                    meta,
                )
            )
        return io.IOSuccess(('pass', [], meta))
    manifest_res = render_lean_manifest(base_data, cand_data)
    if isinstance(manifest_res, result.Failure):
        return io.IOSuccess(
            (
                'fail',
                [
                    evidence.make_finding(
                        'asymptotic',
                        kernel_rel,
                        manifest_res.failure(),
                        repo_root,
                    )
                ],
                meta,
            )
        )
    runner = lean_runner if lean_runner is not None else default_lean_runner
    return runner(repo_root, kernel_rel, manifest_res.unwrap()).map(
        lambda outcome: _finalize_lean_outcome(
            repo_root, kernel_rel, outcome, meta
        )
    )


def _finalize_lean_outcome(
    repo_root: Path,
    kernel_rel: str,
    outcome: tuple[bool, str],
    meta: dict[str, Any],
) -> tuple[str, list[dict[str, str]], dict[str, Any]]:
    ok, detail = outcome
    if not ok:
        return (
            'fail',
            [
                evidence.make_finding(
                    'asymptotic', kernel_rel, detail, repo_root
                )
            ],
            meta,
        )
    meta['lean_verified'] = True
    return 'pass', [], meta


def _parse_base_and_cand(
    repo_root: Path, base_bytes: bytes | None, cand_bytes: bytes
) -> result.Result[tuple[Any, Any], dict[str, str]]:
    cand_res = evidence.parse_json_bytes(cand_bytes)
    if isinstance(cand_res, result.Failure):
        return result.Failure(
            evidence.make_finding(
                'asymptotic',
                _BASELINE_FILE,
                str(cand_res.failure()),
                repo_root,
            )
        )
    if base_bytes is None:
        return result.Success((None, cand_res.unwrap()))
    base_res = evidence.parse_json_bytes(base_bytes)
    if isinstance(base_res, result.Failure):
        return result.Failure(
            evidence.make_finding(
                'asymptotic',
                _BASELINE_FILE,
                str(base_res.failure()),
                repo_root,
            )
        )
    return result.Success((base_res.unwrap(), cand_res.unwrap()))


def _verify_after_kernel(
    repo_root: Path,
    kernel_err: str | None,
    base_bytes: bytes | None,
    cand_bytes: bytes,
    head_methods: dict[str, Any],
    head_digest: str,
    kernel_rel: str,
    require_lean: bool,
    lean_runner: LeanRunner | None,
    meta: dict[str, Any],
) -> io.IOResult[tuple[str, list[dict[str, str]], dict[str, Any]], str]:
    if kernel_err:
        return io.IOSuccess(
            (
                'fail',
                [
                    evidence.make_finding(
                        'asymptotic', kernel_rel, kernel_err, repo_root
                    )
                ],
                meta,
            )
        )
    parsed = _parse_base_and_cand(repo_root, base_bytes, cand_bytes)
    if isinstance(parsed, result.Failure):
        return io.IOSuccess(('fail', [parsed.failure()], meta))
    base_data, cand_data = parsed.unwrap()
    findings, base_defaults = _check_defaults_and_keys(
        repo_root, base_data, cand_data, head_methods, head_digest
    )
    if base_defaults is not None:
        base_segs = (base_data or {}).get('segments', {})
        for key, seg in sorted(cand_data.get('segments', {}).items()):
            findings.extend(
                _check_segment_entry(
                    repo_root, key, seg, base_segs.get(key), base_defaults
                )
            )
    if findings:
        return io.IOSuccess(('fail', findings, meta))
    return _run_lean_stage(
        repo_root,
        base_data,
        cand_data,
        kernel_rel,
        require_lean,
        lean_runner,
        meta,
    )


def verify_asymptotic_complexity(
    repo_root: Path,
    base_bytes: bytes | None,
    cand_bytes: bytes,
    head_methods: dict[str, Any],
    head_digest: str,
    kernel_rel: str = 'proofs/TimeSpace/Asymptotic.lean',
    require_lean: bool = False,
    lean_runner: LeanRunner | None = None,
) -> io.IOResult[tuple[str, list[dict[str, str]], dict[str, Any]], str]:
    """Validate 1-to-1 symbolic time/space bounds and prove via Lean 4."""
    meta: dict[str, Any] = {
        'lean_verified': False,
        'segment_count': len(head_methods),
    }
    return check_kernel_clean(repo_root, kernel_rel).bind(
        lambda kernel_err: _verify_after_kernel(
            repo_root,
            kernel_err,
            base_bytes,
            cand_bytes,
            head_methods,
            head_digest,
            kernel_rel,
            require_lean,
            lean_runner,
            meta,
        )
    )
