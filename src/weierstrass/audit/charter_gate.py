"""Community project invariant charter gate preventing goal and boundary
drift."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from returns import io, result

from . import evidence, topos_graph

_CHARTER_FILE = 'invariant-charter.json'
_REQUIRED_KEYS = (
    'project_name',
    'problem_statement',
    'non_goals',
    'target_medal',
    'allowed_source_roots',
    'protected_paths',
    'layer_boundaries',
    'max_changed_files',
)


def _matches_prefix(path: str, prefixes: list[str]) -> bool:
    norm = path.replace('\\', '/')
    for pref in prefixes:
        clean = pref.replace('\\', '/').rstrip('/')
        if norm == clean or norm.startswith(clean + '/'):
            return True
    return False


def _validate_charter_shape(
    repo_root: Path, charter: dict[str, Any]
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for key in _REQUIRED_KEYS:
        if key not in charter or charter[key] in ('', None):
            findings.append(
                evidence.make_finding(
                    'invariants',
                    _CHARTER_FILE,
                    f'missing charter key: {key}',
                    repo_root,
                )
            )
    if charter.get('target_medal') != 'PLATINUM':
        findings.append(
            evidence.make_finding(
                'invariants',
                _CHARTER_FILE,
                'target_medal must remain PLATINUM',
                repo_root,
            )
        )
    req_spec = str(charter.get('required_openspec', ''))
    if req_spec and not (repo_root / req_spec).is_file():
        findings.append(
            evidence.make_finding(
                'invariants',
                req_spec,
                'required OpenSpec document missing',
                repo_root,
            )
        )
    return findings


def _forbidden_import_findings(
    repo_root: Path, rel: str, imports: list[str], forbidden: list[str]
) -> list[dict[str, str]]:
    return [
        evidence.make_finding(
            'invariants',
            rel,
            f'layer boundary violation: forbids importing {imp}',
            repo_root,
        )
        for imp in imports
        if any(imp == bad or imp.startswith(bad + '.') for bad in forbidden)
    ]


def _scan_layer_rule(
    repo_root: Path, mdg: dict[str, dict[str, Any]], rule: dict[str, Any]
) -> list[dict[str, str]]:
    src_prefix = str(rule.get('module_prefix', ''))
    forbidden = [str(item) for item in rule.get('forbidden_imports', [])]
    findings: list[dict[str, str]] = []
    for rel, entry in mdg.items():
        if not _matches_prefix(rel, [src_prefix]):
            continue
        findings.extend(
            _forbidden_import_findings(
                repo_root, rel, entry.get('imports', []), forbidden
            )
        )
    return findings


def _scan_layer_boundaries(
    repo_root: Path,
    mdg: dict[str, dict[str, Any]],
    boundaries: list[dict[str, Any]],
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for rule in boundaries:
        findings.extend(_scan_layer_rule(repo_root, mdg, rule))
    return findings


def _check_layer_boundaries(
    repo_root: Path,
    all_python_files: list[str],
    boundaries: list[dict[str, Any]],
) -> io.IOResult[list[dict[str, str]], str]:
    if not boundaries:
        return io.IOSuccess([])
    return topos_graph.build_repo_mdg(repo_root, all_python_files).map(
        lambda mdg: _scan_layer_boundaries(repo_root, mdg, boundaries)
    )


def _check_changed_path_rules(
    repo_root: Path,
    changed_files: list[str],
    protected: list[str],
    generated_allowed: set[str],
    allowed_roots: list[str],
    allow_protected_edits: bool,
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for rel in changed_files:
        norm_rel = rel.replace('\\', '/')
        is_generated = norm_rel in generated_allowed
        if (
            not allow_protected_edits
            and not is_generated
            and _matches_prefix(rel, protected)
        ):
            findings.append(
                evidence.make_finding(
                    'invariants',
                    rel,
                    'edit touches protected governance/policy path',
                    repo_root,
                )
            )
        if rel.endswith('.py') and not _matches_prefix(rel, allowed_roots):
            findings.append(
                evidence.make_finding(
                    'invariants',
                    rel,
                    'python file outside allowed_source_roots',
                    repo_root,
                )
            )
    return findings


def verify_invariant_charter(
    repo_root: Path,
    charter_bytes: bytes,
    changed_files: list[str],
    all_python_files: list[str],
    allow_protected_edits: bool = False,
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    """Enforce project goal charter, protected paths, scope cap, and
    layers."""
    parsed = evidence.parse_json_bytes(charter_bytes)
    if isinstance(parsed, result.Failure):
        return io.IOSuccess(
            (
                'fail',
                [
                    evidence.make_finding(
                        'invariants',
                        _CHARTER_FILE,
                        str(parsed.failure()),
                        repo_root,
                    )
                ],
            )
        )
    charter = parsed.unwrap()
    findings = _validate_charter_shape(repo_root, charter)
    max_changed = min(200, int(charter.get('max_changed_files', 200)))
    if len(changed_files) > max_changed:
        findings.append(
            evidence.make_finding(
                'invariants',
                '.',
                f'changed file count {len(changed_files)} '
                f'exceeds cap {max_changed}',
                repo_root,
            )
        )
    protected = [str(p) for p in charter.get('protected_paths', [])]
    generated_allowed = {
        str(p).replace('\\', '/')
        for p in charter.get('generated_candidate_paths', [])
    }
    allowed_roots = [
        str(p) for p in charter.get('allowed_source_roots', [])
    ] + ['tests']
    findings.extend(
        _check_changed_path_rules(
            repo_root,
            changed_files,
            protected,
            generated_allowed,
            allowed_roots,
            allow_protected_edits,
        )
    )
    return _check_layer_boundaries(
        repo_root, all_python_files, charter.get('layer_boundaries', [])
    ).map(
        lambda b_findings: (
            'pass' if not (findings + b_findings) else 'fail',
            findings + b_findings,
        )
    )
