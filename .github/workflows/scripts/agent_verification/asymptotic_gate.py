"""Symbolic time and space complexity gate backed by the Lean 4 kernel."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import evidence, git_base

LeanRunner = Callable[[Path, str, str], tuple[bool, str]]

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


def rank_le(left: tuple[int, int, int], right: tuple[int, int, int]) -> bool:
    """Return True when growth rank left is dominated by right."""
    return left <= right


def _combine_bin(
    op: str, left: tuple[int, int, int], right: tuple[int, int, int]
) -> tuple[int, int, int]:
    if op == 'OMul' and left[0] == 0 and right[0] == 0:
        return (0, left[1] + right[1], left[2] + right[2])
    return right if rank_le(left, right) else left


def _parse_tokens(
    tokens: list[str], pos: int
) -> tuple[str, tuple[int, int, int], int]:
    if pos >= len(tokens):
        raise ValueError('unexpected end of symbolic complexity expression')
    tok = tokens[pos]
    if tok == '(':
        lean_inner, r_inner, next_pos = _parse_tokens(tokens, pos + 1)
        if next_pos >= len(tokens) or tokens[next_pos] != ')':
            raise ValueError(
                'missing closing parenthesis in complexity expression'
            )
        return lean_inner, r_inner, next_pos + 1
    if tok in _ATOMS:
        lean_name, rank = _ATOMS[tok]
        return lean_name, rank, pos + 1
    if tok == 'poly':
        return _parse_poly(tokens, pos)
    if tok in _BIN_OPS:
        op = _BIN_OPS[tok]
        l_lean, l_rank, p1 = _parse_tokens(tokens, pos + 1)
        r_lean, r_rank, p2 = _parse_tokens(tokens, p1)
        return (
            f'({op} {l_lean} {r_lean})',
            _combine_bin(op, l_rank, r_rank),
            p2,
        )
    raise ValueError(f'unsupported complexity token: {tok!r}')


def _parse_poly(
    tokens: list[str], pos: int
) -> tuple[str, tuple[int, int, int], int]:
    if pos + 1 >= len(tokens) or not tokens[pos + 1].isdigit():
        raise ValueError(
            'poly operator requires a non-negative integer degree'
        )
    deg = int(tokens[pos + 1])
    if deg > 12:
        raise ValueError(f'poly degree {deg} exceeds maximum allowed 12')
    return f'(ComplexityExpr.poly {deg})', (0, deg, 0), pos + 2


def parse_complexity_expr(raw: object) -> tuple[str, tuple[int, int, int]]:
    """Parse and sanitize a symbolic asymptotic expression into Lean syntax and
    rank."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError('complexity expression must be a non-empty string')
    if not _ALLOWED_CHARS_RE.match(raw):
        raise ValueError(
            f'disallowed characters in complexity expression: {raw!r}'
        )
    tokens = _TOKEN_RE.findall(raw)
    if ''.join(tokens) != ''.join(raw.split()):
        raise ValueError(f'malformed complexity expression: {raw!r}')
    lean_expr, rank, next_pos = _parse_tokens(tokens, 0)
    if next_pos != len(tokens):
        raise ValueError(f'trailing tokens in complexity expression: {raw!r}')
    return lean_expr, rank


def find_lean_binary() -> str | None:
    """Locate the Lean 4 kernel binary via LEAN_BIN, PATH, or user-local
    install."""
    env_bin = os.environ.get('LEAN_BIN', '').strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    on_path = shutil.which('lean')
    if on_path:
        return on_path
    local_bin = Path.home() / '.local/bin/lean'
    return str(local_bin) if local_bin.is_file() else None


def check_kernel_clean(repo_root: Path, kernel_rel: str) -> str | None:
    """Ensure the Lean kernel file exists and contains no sorry or axiom
    declarations."""
    kernel_path = repo_root / kernel_rel
    if not kernel_path.is_file():
        return f'missing Lean proof kernel: {kernel_rel}'
    raw = kernel_path.read_text(encoding='utf-8')
    stripped = _LINE_COMMENT_RE.sub('', _BLOCK_COMMENT_RE.sub('', raw))
    if _FORBIDDEN_KERNEL_RE.search(stripped):
        return f'Lean kernel {kernel_rel} must not contain sorry or axiom'
    return None


def _collect_manifest_rows(
    base_segs: dict[str, Any],
    cand_segs: dict[str, Any],
    base_defaults: tuple[str, str],
) -> tuple[list[str], list[str], list[str]]:
    seg_rows: list[str] = []
    rat_rows: list[str] = []
    thr_rows: list[str] = []
    for key in sorted(cand_segs):
        seg = cand_segs[key]
        t_lean, _ = parse_complexity_expr(seg['time'])
        s_lean, _ = parse_complexity_expr(seg['space'])
        tt_lean, _ = parse_complexity_expr(seg['time_threshold'])
        st_lean, _ = parse_complexity_expr(seg['space_threshold'])
        seg_rows.append(f'({t_lean}, {s_lean}, {tt_lean}, {st_lean})')
        base_seg = base_segs.get(key)
        if base_seg is not None:
            bt_lean, _ = parse_complexity_expr(base_seg['time'])
            bs_lean, _ = parse_complexity_expr(base_seg['space'])
            btt_lean, _ = parse_complexity_expr(base_seg['time_threshold'])
            bst_lean, _ = parse_complexity_expr(base_seg['space_threshold'])
            rat_rows.append(f'({bt_lean}, {t_lean}, {bs_lean}, {s_lean})')
            thr_rows.append(f'({tt_lean}, {btt_lean})')
            thr_rows.append(f'({st_lean}, {bst_lean})')
        else:
            thr_rows.append(f'({tt_lean}, {base_defaults[0]})')
            thr_rows.append(f'({st_lean}, {base_defaults[1]})')
    return seg_rows, rat_rows, thr_rows


def _chunk_theorems(
    prefix: str, fn_name: str, rows: list[str], size: int = 32
) -> list[str]:
    if not rows:
        return [f'theorem {prefix}_0 : {fn_name} [] = true := rfl']
    out: list[str] = []
    for idx in range(0, len(rows), size):
        body = ', '.join(rows[idx : idx + size])
        out.append(
            f'theorem {prefix}_{idx // size} : '
            f'{fn_name} [{body}] = true := rfl'
        )
    return out


def render_lean_manifest(
    base_data: dict[str, Any] | None,
    cand_data: dict[str, Any],
) -> str:
    """Render a chunked Lean 4 proof manifest asserting every bound and
    ratchet."""
    cand_def = cand_data.get('default_thresholds', {})
    base_def = (base_data or cand_data).get('default_thresholds', {})
    cd_t, _ = parse_complexity_expr(cand_def.get('time'))
    cd_s, _ = parse_complexity_expr(cand_def.get('space'))
    bd_t, _ = parse_complexity_expr(base_def.get('time'))
    bd_s, _ = parse_complexity_expr(base_def.get('space'))
    base_segs = (base_data or {}).get('segments', {})
    cand_segs = cand_data.get('segments', {})
    seg_rows, rat_rows, thr_rows = _collect_manifest_rows(
        base_segs, cand_segs, (bd_t, bd_s)
    )
    lines = [
        'import TimeSpace.Asymptotic',
        'open TimeSpace.Asymptotic',
        f'theorem default_time_ratchet : le {cd_t} {bd_t} = true := rfl',
        f'theorem default_space_ratchet : le {cd_s} {bd_s} = true := rfl',
        *_chunk_theorems('segments_ok', 'allSegmentsOk', seg_rows),
        *_chunk_theorems('ratchets_ok', 'allRatchetsOk', rat_rows),
        *_chunk_theorems('thresholds_ok', 'allThresholdsOk', thr_rows),
    ]
    return '\n'.join(lines) + '\n'


def _default_lean_runner(
    repo_root: Path, kernel_rel: str, manifest_text: str
) -> tuple[bool, str]:
    lean_bin = find_lean_binary()
    if lean_bin is None:
        return False, 'lean kernel binary not found'
    kernel_path = repo_root / kernel_rel
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        pkg_dir = tmp_dir / 'TimeSpace'
        pkg_dir.mkdir(parents=True)
        olean = pkg_dir / 'Asymptotic.olean'
        build = git_base.run_command(
            [lean_bin, '-o', str(olean), str(kernel_path)], cwd=repo_root
        )
        if build.returncode != 0:
            err = (
                (build.stderr + build.stdout)
                .decode('utf-8', errors='replace')
                .strip()
            )
            return False, f'Lean kernel compile failed: {err}'
        manifest = tmp_dir / 'VerifyManifest.lean'
        manifest.write_text(manifest_text, encoding='utf-8')
        lib_proc = git_base.run_command([lean_bin, '--print-libdir'])
        libdir = lib_proc.stdout.decode('utf-8', errors='replace').strip()
        lean_path = (
            f'{tmp_dir}{os.pathsep}{libdir}' if libdir else str(tmp_dir)
        )
        env = {**os.environ, 'LEAN_PATH': lean_path}
        check = git_base.run_command(
            [lean_bin, str(manifest)], cwd=tmp_dir, env=env
        )
        out = (
            (check.stderr + check.stdout)
            .decode('utf-8', errors='replace')
            .strip()
        )
        if check.returncode != 0 or _FORBIDDEN_KERNEL_RE.search(out):
            return False, f'Lean proof verification failed: {out}'
        return True, 'ok'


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
    findings: list[dict[str, str]] = []
    if base_seg is None:
        if not rank_le(tt_rank, base_defaults[0]) or not rank_le(
            st_rank, base_defaults[1]
        ):
            findings.append(
                evidence.make_finding(
                    'asymptotic',
                    key,
                    'new segment threshold exceeds PR-base default',
                    repo_root,
                )
            )
        return findings
    _, bt_rank = parse_complexity_expr(base_seg.get('time'))
    _, bs_rank = parse_complexity_expr(base_seg.get('space'))
    _, btt_rank = parse_complexity_expr(base_seg.get('time_threshold'))
    _, bst_rank = parse_complexity_expr(base_seg.get('space_threshold'))
    if not rank_le(t_rank, bt_rank) or not rank_le(tt_rank, btt_rank):
        findings.append(
            evidence.make_finding(
                'asymptotic', key, 'time regression vs PR base', repo_root
            )
        )
    if not rank_le(s_rank, bs_rank) or not rank_le(st_rank, bst_rank):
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
    try:
        _, t_rank = parse_complexity_expr(seg.get('time'))
        _, s_rank = parse_complexity_expr(seg.get('space'))
        _, tt_rank = parse_complexity_expr(seg.get('time_threshold'))
        _, st_rank = parse_complexity_expr(seg.get('space_threshold'))
    except ValueError as exc:
        return [
            *findings,
            evidence.make_finding('asymptotic', key, str(exc), repo_root),
        ]
    if not rank_le(t_rank, tt_rank):
        findings.append(
            evidence.make_finding(
                'asymptotic', key, 'time exceeds time_threshold', repo_root
            )
        )
    if not rank_le(s_rank, st_rank):
        findings.append(
            evidence.make_finding(
                'asymptotic', key, 'space exceeds space_threshold', repo_root
            )
        )
    ranks = (t_rank, s_rank, tt_rank, st_rank)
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
    missing = sorted(set(head_methods) - set(cand_segs))
    extra = sorted(set(cand_segs) - set(head_methods))
    for key in missing:
        findings.append(
            evidence.make_finding(
                'asymptotic',
                key,
                'missing symbolic time/space bound',
                repo_root,
            )
        )
    for key in extra:
        findings.append(
            evidence.make_finding(
                'asymptotic',
                key,
                'stale symbolic bound not in HEAD',
                repo_root,
            )
        )
    try:
        cd = cand_data.get('default_thresholds', {})
        bd = (base_data or cand_data).get('default_thresholds', {})
        _, cdt = parse_complexity_expr(cd.get('time'))
        _, cds = parse_complexity_expr(cd.get('space'))
        _, bdt = parse_complexity_expr(bd.get('time'))
        _, bds = parse_complexity_expr(bd.get('space'))
    except ValueError as exc:
        return [
            *findings,
            evidence.make_finding(
                'asymptotic', 'default_thresholds', str(exc), repo_root
            ),
        ], None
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
) -> tuple[str, list[dict[str, str]], dict[str, Any]]:
    want_lean = (
        require_lean or os.environ.get('WEIERSTRASS_REQUIRE_LEAN') == '1'
    )
    if lean_runner is None and find_lean_binary() is None:
        if want_lean:
            msg = 'lean kernel required but not found'
            return (
                'fail',
                [
                    evidence.make_finding(
                        'asymptotic', kernel_rel, msg, repo_root
                    )
                ],
                meta,
            )
        return 'pass', [], meta
    runner = lean_runner if lean_runner is not None else _default_lean_runner
    manifest = render_lean_manifest(base_data, cand_data)
    ok, detail = runner(repo_root, kernel_rel, manifest)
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


def verify_asymptotic_complexity(
    repo_root: Path,
    base_bytes: bytes | None,
    cand_bytes: bytes,
    head_methods: dict[str, Any],
    head_digest: str,
    kernel_rel: str = 'proofs/TimeSpace/Asymptotic.lean',
    require_lean: bool = False,
    lean_runner: LeanRunner | None = None,
) -> tuple[str, list[dict[str, str]], dict[str, Any]]:
    """Validate 1-to-1 symbolic time/space bounds and prove them via the Lean 4
    kernel."""
    meta: dict[str, Any] = {
        'lean_verified': False,
        'segment_count': len(head_methods),
    }
    kernel_err = check_kernel_clean(repo_root, kernel_rel)
    if kernel_err:
        return (
            'fail',
            [
                evidence.make_finding(
                    'asymptotic', kernel_rel, kernel_err, repo_root
                )
            ],
            meta,
        )
    try:
        cand_data = json.loads(cand_bytes.decode('utf-8'))
        base_data = (
            json.loads(base_bytes.decode('utf-8'))
            if base_bytes is not None
            else None
        )
    except ValueError as exc:
        err = evidence.make_finding(
            'asymptotic', _BASELINE_FILE, str(exc), repo_root
        )
        return 'fail', [err], meta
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
        return 'fail', findings, meta
    return _run_lean_stage(
        repo_root,
        base_data,
        cand_data,
        kernel_rel,
        require_lean,
        lean_runner,
        meta,
    )
