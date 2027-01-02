"""Symbolic time/space complexity gate backed by the Lean 4 kernel."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from returns import io, result

from . import asymptotic_expr as expr
from . import asymptotic_lean as lean
from . import evidence

_FILE = 'asymptotic-complexity-baseline.json'
_Finding = dict[str, str]
_Meta = dict[str, Any]
_Out = tuple[str, list[_Finding], _Meta]
_OutIO = io.IOResult[_Out, str]
_Ranks = tuple[expr.Rank, expr.Rank, expr.Rank, expr.Rank]
_DefPair = tuple[expr.Rank, expr.Rank]

LeanRunner = lean.LeanRunner
rank_le = expr.rank_le
parse_complexity_expr = expr.parse_complexity_expr
render_lean_manifest = expr.render_lean_manifest
find_lean_binary = lean.find_lean_binary
default_lean_runner = lean.default_lean_runner


def _mk(root: Path, path: str, msg: str) -> _Finding:
    return evidence.make_finding('asymptotic', path, msg, root)


def check_kernel_clean(
    repo_root: Path, kernel_rel: str
) -> io.IOResult[str | None, str]:
    """Ensure the Lean kernel file exists without sorry or axiom."""
    kpath = repo_root / kernel_rel
    if not kpath.is_file():
        return io.IOSuccess(f'missing Lean proof kernel: {kernel_rel}')
    return evidence.read_bytes_io(kpath).map(
        lambda raw: (
            f'Lean kernel {kernel_rel} must not contain sorry or axiom'
            if expr.has_forbidden_kernel_tokens(raw.decode('utf-8'), True)
            else None
        )
    )


def _compare_base_ranks(
    root: Path, key: str, ranks: _Ranks, base_seg: _Meta
) -> list[_Finding]:
    parsed_b = expr.parse_four_exprs(base_seg)
    if isinstance(parsed_b, result.Failure):
        return [_mk(root, key, parsed_b.failure())]
    bt, bs, btt, bst = parsed_b.unwrap()
    t_r, s_r, tt_r, st_r = ranks
    out: list[_Finding] = []
    if not rank_le(t_r, bt[1]) or not rank_le(tt_r, btt[1]):
        out.append(_mk(root, key, 'time regression vs PR base'))
    if not rank_le(s_r, bs[1]) or not rank_le(st_r, bst[1]):
        out.append(_mk(root, key, 'space regression vs PR base'))
    return out


def _check_segment_ratchet(
    root: Path,
    key: str,
    ranks: _Ranks,
    base_seg: _Meta | None,
    base_defaults: _DefPair,
) -> list[_Finding]:
    if base_seg is not None:
        return _compare_base_ranks(root, key, ranks, base_seg)
    if not rank_le(ranks[2], base_defaults[0]) or not rank_le(
        ranks[3], base_defaults[1]
    ):
        return [
            _mk(root, key, 'new segment threshold exceeds PR-base default')
        ]
    return []


def _check_segment_entry(
    root: Path,
    key: str,
    seg: Any,
    base_seg: _Meta | None,
    base_defaults: _DefPair,
) -> list[_Finding]:
    if not isinstance(seg, dict):
        return [_mk(root, key, 'segment must be a JSON object')]
    out: list[_Finding] = []
    why = seg.get('rationale')
    if not isinstance(why, str) or not why.strip():
        out.append(_mk(root, key, 'missing rationale'))
    parsed = expr.parse_four_exprs(seg)
    if isinstance(parsed, result.Failure):
        return [*out, _mk(root, key, parsed.failure())]
    tp, sp, ttp, stp = parsed.unwrap()
    if not rank_le(tp[1], ttp[1]):
        out.append(_mk(root, key, 'time exceeds time_threshold'))
    if not rank_le(sp[1], stp[1]):
        out.append(_mk(root, key, 'space exceeds space_threshold'))
    ranks = (tp[1], sp[1], ttp[1], stp[1])
    out.extend(
        _check_segment_ratchet(root, key, ranks, base_seg, base_defaults)
    )
    return out


def _check_segment_key_diff(
    root: Path, head_methods: _Meta, cand_segs: _Meta
) -> list[_Finding]:
    missing = [
        _mk(root, k, 'missing symbolic time/space bound')
        for k in sorted(set(head_methods) - set(cand_segs))
    ]
    stale = [
        _mk(root, k, 'stale symbolic bound not in HEAD')
        for k in sorted(set(cand_segs) - set(head_methods))
    ]
    return missing + stale


def _check_default_thresholds(
    root: Path, base_data: _Meta | None, cand_data: _Meta
) -> tuple[list[_Finding], _DefPair | None]:
    defs = expr.parse_default_pair(cand_data, base_data)
    if isinstance(defs, result.Failure):
        return [_mk(root, 'default_thresholds', defs.failure())], None
    cdt, cds, bdt, bds = defs.unwrap()
    out: list[_Finding] = []
    if not rank_le(cdt[1], bdt[1]) or not rank_le(cds[1], bds[1]):
        out.append(
            _mk(
                root,
                'default_thresholds',
                'default threshold weakened vs PR base',
            )
        )
    return out, (bdt[1], bds[1])


def _check_defaults_and_keys(
    root: Path,
    base_data: _Meta | None,
    cand_data: _Meta,
    head_methods: _Meta,
    head_digest: str,
) -> tuple[list[_Finding], _DefPair | None]:
    out: list[_Finding] = []
    if cand_data.get('source_digest') != head_digest:
        out.append(
            _mk(
                root,
                _FILE,
                'candidate source_digest does not match HEAD Python tree',
            )
        )
    segs = cand_data.get('segments')
    if not isinstance(segs, dict):
        return [*out, _mk(root, _FILE, 'segments must be a dict')], None
    out.extend(_check_segment_key_diff(root, head_methods, segs))
    d_out, defaults = _check_default_thresholds(root, base_data, cand_data)
    return out + d_out, defaults


def _run_lean_stage(
    root: Path,
    base_data: _Meta | None,
    cand_data: _Meta,
    kernel_rel: str,
    require_lean: bool,
    lean_runner: LeanRunner | None,
    meta: _Meta,
) -> _OutIO:
    want = require_lean or os.environ.get('WEIERSTRASS_REQUIRE_LEAN') == '1'
    if lean_runner is None and find_lean_binary() is None:
        if want:
            return io.IOSuccess(
                (
                    'fail',
                    [
                        _mk(
                            root,
                            kernel_rel,
                            'lean kernel required but not found',
                        )
                    ],
                    meta,
                )
            )
        return io.IOSuccess(('pass', [], meta))
    manifest_res = render_lean_manifest(base_data, cand_data)
    if isinstance(manifest_res, result.Failure):
        return io.IOSuccess(
            ('fail', [_mk(root, kernel_rel, manifest_res.failure())], meta)
        )
    active = lean_runner if lean_runner is not None else default_lean_runner
    return active(root, kernel_rel, manifest_res.unwrap()).map(
        lambda outcome: _finalize_lean_outcome(root, kernel_rel, outcome, meta)
    )


def _finalize_lean_outcome(
    root: Path, kernel_rel: str, outcome: tuple[bool, str], meta: _Meta
) -> _Out:
    ok, detail = outcome
    if not ok:
        return 'fail', [_mk(root, kernel_rel, detail)], meta
    meta['lean_verified'] = True
    return 'pass', [], meta


def _parse_base_and_cand(
    root: Path, base_bytes: bytes | None, cand_bytes: bytes
) -> result.Result[tuple[Any, Any], _Finding]:
    cand_res = evidence.parse_json_bytes(cand_bytes)
    if isinstance(cand_res, result.Failure):
        return result.Failure(_mk(root, _FILE, str(cand_res.failure())))
    if base_bytes is None:
        return result.Success((None, cand_res.unwrap()))
    base_res = evidence.parse_json_bytes(base_bytes)
    if isinstance(base_res, result.Failure):
        return result.Failure(_mk(root, _FILE, str(base_res.failure())))
    return result.Success((base_res.unwrap(), cand_res.unwrap()))


def _verify_after_kernel(
    root: Path,
    kernel_err: str | None,
    base_bytes: bytes | None,
    cand_bytes: bytes,
    head_methods: _Meta,
    head_digest: str,
    kernel_rel: str,
    require_lean: bool,
    lean_runner: LeanRunner | None,
    meta: _Meta,
) -> _OutIO:
    if kernel_err:
        return io.IOSuccess(
            ('fail', [_mk(root, kernel_rel, kernel_err)], meta)
        )
    parsed = _parse_base_and_cand(root, base_bytes, cand_bytes)
    if isinstance(parsed, result.Failure):
        return io.IOSuccess(('fail', [parsed.failure()], meta))
    base_data, cand_data = parsed.unwrap()
    out, defaults = _check_defaults_and_keys(
        root, base_data, cand_data, head_methods, head_digest
    )
    if defaults is not None:
        b_segs = (base_data or {}).get('segments', {})
        for k, seg in sorted(cand_data.get('segments', {}).items()):
            out.extend(
                _check_segment_entry(root, k, seg, b_segs.get(k), defaults)
            )
    if out:
        return io.IOSuccess(('fail', out, meta))
    return _run_lean_stage(
        root, base_data, cand_data, kernel_rel, require_lean, lean_runner, meta
    )


def verify_asymptotic_complexity(
    repo_root: Path,
    base_bytes: bytes | None,
    cand_bytes: bytes,
    head_methods: _Meta,
    head_digest: str,
    kernel_rel: str = 'proofs/TimeSpace/Asymptotic.lean',
    require_lean: bool = False,
    lean_runner: LeanRunner | None = None,
) -> _OutIO:
    """Validate 1-to-1 symbolic time/space bounds and prove via Lean 4."""
    meta: _Meta = {'lean_verified': False, 'segment_count': len(head_methods)}
    return check_kernel_clean(repo_root, kernel_rel).bind(
        lambda err: _verify_after_kernel(
            repo_root,
            err,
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
