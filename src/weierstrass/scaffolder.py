"""Scaffolder stamping out self-verifying community repositories."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from returns import io, result

from . import charter, interfaces, minter, models, templates

_ASSET_REL = '.weierstrass'
_INIT_FILE = '__init__.py'
_COPY_ITEMS = (
    '.weierstrass',
    '.agents',
    'docs',
    'proofs',
    'Dockerfile.semgrep',
    'Dockerfile.test',
    'Makefile',
    '.topos.toml',
    '.mcp.json',
    '.gitignore',
    '.dockerignore',
    'codecov.yml',
    'LICENSE',
    'AGENTS.md',
    'CONTRIBUTING.md',
    'tests/conftest.py',
    'tests/support',
)


def _is_slug_char(ch: str) -> bool:
    return ('a' <= ch <= 'z') or ('0' <= ch <= '9') or ch == '_'


def _normalize_slug(project_name: str) -> result.Result[str, str]:
    slug = project_name.strip().lower().replace('-', '_')
    valid = (
        bool(slug)
        and ('a' <= slug[0] <= 'z')
        and all(_is_slug_char(c) for c in slug)
    )
    if not valid:
        return result.Failure(
            f'invalid project name for Python package slug: {project_name!r}'
        )
    return result.Success(slug)


def _run_git(target: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ['git', '-C', str(target), *args],
        check=True,
        capture_output=True,
        shell=False,
    )
    return proc.stdout.decode('utf-8').strip()


def _copy_template_assets(template_root: Path, target_dir: Path) -> None:
    for rel in _COPY_ITEMS:
        src = template_root / rel
        dest = target_dir / rel
        if src.is_dir():
            shutil.copytree(
                src,
                dest,
                ignore=shutil.ignore_patterns('__pycache__', '*.pyc'),
            )
        elif src.is_file():
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)


def _write_starter_sources(
    src_pkg: Path, tests_dir: Path, project_name: str, slug: str, problem: str
) -> None:
    (src_pkg / _INIT_FILE).write_text(
        templates.render_starter_init(project_name, problem), encoding='utf-8'
    )
    (src_pkg / 'models.py').write_text(
        templates.render_starter_models(project_name), encoding='utf-8'
    )
    (src_pkg / 'interfaces.py').write_text(
        templates.render_starter_interfaces(project_name), encoding='utf-8'
    )
    (src_pkg / 'invariants.py').write_text(
        templates.render_starter_invariants(project_name), encoding='utf-8'
    )
    (tests_dir / 'test_invariants.py').write_text(
        templates.render_starter_test(slug), encoding='utf-8'
    )


def _write_project_files(
    template_root: Path,
    target_dir: Path,
    project_name: str,
    slug: str,
    problem_statement: str,
) -> None:
    src_pkg = target_dir / 'src' / slug
    src_pkg.mkdir(parents=True, exist_ok=True)
    tests_dir = target_dir / 'tests' / 'unit'
    tests_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / 'tests' / _INIT_FILE).write_text('', encoding='utf-8')
    (tests_dir / _INIT_FILE).write_text('', encoding='utf-8')
    (target_dir / 'pyproject.toml').write_text(
        templates.render_pyproject(project_name, slug, problem_statement),
        encoding='utf-8',
    )
    base_lock_path = template_root / 'uv.lock'
    base_lock = (
        base_lock_path.read_text(encoding='utf-8')
        if base_lock_path.is_file()
        else ''
    )
    (target_dir / 'uv.lock').write_text(
        templates.render_uv_lock(project_name, base_lock), encoding='utf-8'
    )
    _write_starter_sources(
        src_pkg, tests_dir, project_name, slug, problem_statement
    )
    (target_dir / 'README.md').write_text(
        templates.render_readme(project_name, problem_statement),
        encoding='utf-8',
    )


def _write_project_policies(
    target_dir: Path,
    project_name: str,
    slug: str,
    problem_statement: str,
    non_goals: list[str],
    maintainer: str,
) -> None:
    asset_dir = target_dir / _ASSET_REL
    spec = charter.build_default_charter(
        project_name, slug, problem_statement, non_goals, maintainer
    )
    (asset_dir / 'invariant-charter.json').write_text(
        templates.render_json(spec.to_dict()), encoding='utf-8'
    )
    contracts = {
        'schema_version': '1.0.0',
        'contracts': [
            {
                'module': f'{slug}.invariants',
                'path': f'src/{slug}/invariants.py',
                'module_sha256': '0' * 64,
                'callables': ['is_non_empty_label', 'clamp_score'],
            }
        ],
    }
    (asset_dir / 'crosshair-contracts.json').write_text(
        templates.render_json(contracts), encoding='utf-8'
    )


def _write_starter_asymptotic(
    target_dir: Path, template_root: Path, source_revision: str
) -> None:
    comp = templates.read_json_dict(
        target_dir / _ASSET_REL / 'complexity-baseline.json'
    )
    base_asym_path = (
        template_root / _ASSET_REL / 'asymptotic-complexity-baseline.json'
    )
    base_segments = (
        templates.read_json_dict(base_asym_path).get('segments', {})
        if base_asym_path.is_file()
        else {}
    )
    payload = templates.render_starter_asymptotic(
        source_revision,
        str(comp['source_digest']),
        comp.get('methods', {}),
        base_segments,
    )
    (
        target_dir / _ASSET_REL / 'asymptotic-complexity-baseline.json'
    ).write_text(templates.render_json(payload), encoding='utf-8')


@io.impure_safe
def _prepare_tree(
    resolved: Path,
    tpl_root: Path,
    project_name: str,
    slug: str,
    problem_statement: str,
    goals: list[str],
    maintainer: str,
) -> Path:
    resolved.mkdir(parents=True, exist_ok=True)
    _copy_template_assets(tpl_root, resolved)
    _write_project_files(
        tpl_root, resolved, project_name, slug, problem_statement
    )
    _write_project_policies(
        resolved, project_name, slug, problem_statement, goals, maintainer
    )
    return resolved


@io.impure_safe
def _git_initial_commit(resolved: Path, project_name: str) -> str:
    _run_git(resolved, ['init', '-b', 'main'])
    _run_git(resolved, ['config', 'user.name', 'weierstrass-bot'])
    _run_git(resolved, ['config', 'user.email', 'weierstrass@example.invalid'])
    _run_git(resolved, ['add', '.'])
    _run_git(
        resolved,
        ['commit', '-m', f'chore: scaffold {project_name} from weierstrass'],
    )
    return _run_git(resolved, ['rev-parse', 'HEAD'])


@io.impure_safe
def _git_amend(resolved: Path) -> Path:
    _run_git(resolved, ['add', '.'])
    _run_git(resolved, ['commit', '--amend', '--no-edit'])
    return resolved


@io.impure_safe
def _write_asym_step(resolved: Path, tpl_root: Path, source_rev: str) -> Path:
    _write_starter_asymptotic(resolved, tpl_root, source_rev)
    return resolved


def _finalize_repo(
    resolved: Path, tpl_root: Path, project_name: str, init_git: bool
) -> io.IOResult[Path, str]:
    mint_first = minter.mint_repository_baselines(
        resolved, '0' * 40, seal_crosshair=True
    )
    return mint_first.bind(
        lambda _: _write_asym_step(resolved, tpl_root, '0' * 40)
        .alt(str)
        .bind(
            lambda _: (
                io.IOSuccess(resolved)
                if not init_git
                else _git_initial_commit(resolved, project_name)
                .alt(str)
                .bind(
                    lambda head_sha: minter.mint_repository_baselines(
                        resolved, head_sha, seal_crosshair=True
                    ).bind(lambda _: _git_amend(resolved).alt(str))
                )
            )
        )
    )


class _ScaffoldOperation:
    """OperationPort adapter executing project scaffolding via the joint."""

    def execute(
        self, request: models.ScaffoldRequest
    ) -> io.IOResult[Path, str]:
        return scaffold_project(
            request.target_dir,
            request.project_name,
            request.problem_statement,
            list(request.non_goals),
            request.maintainer,
            request.template_root,
            init_git=request.init_git,
        )


def run_scaffold_joint(
    target_dir: Path,
    project_name: str,
    problem_statement: str,
    non_goals: list[str],
    maintainer: str,
    template_root: Path,
    init_git: bool = True,
) -> io.IOResult[Path, str]:
    """Validate ScaffoldRequest and run scaffolding through the joint."""
    request = models.ScaffoldRequest(
        target_dir=target_dir,
        project_name=project_name,
        problem_statement=problem_statement,
        non_goals=tuple(non_goals),
        maintainer=maintainer,
        template_root=template_root,
        init_git=init_git,
    )
    ctx = models.TraceContext(
        trace_id=f'init-{project_name}',
        span_name='cli.init',
        operation='scaffold',
    )
    return interfaces.run_through_joint(
        ctx, request, _ScaffoldOperation(), interfaces.default_hooks()
    )


def scaffold_project(
    target_dir: Path,
    project_name: str,
    problem_statement: str,
    non_goals: list[str],
    maintainer: str,
    template_root: Path,
    init_git: bool = True,
) -> io.IOResult[Path, str]:
    """Create a ready-to-verify community project from weierstrass."""
    resolved = target_dir.resolve()
    tpl_root = template_root.resolve()
    goals = (
        non_goals
        if non_goals
        else ['Scope changes outside the declared problem statement']
    )
    return io.IOResult.from_result(_normalize_slug(project_name)).bind(
        lambda slug: _prepare_tree(
            resolved,
            tpl_root,
            project_name,
            slug,
            problem_statement,
            goals,
            maintainer,
        )
        .alt(str)
        .bind(
            lambda _: _finalize_repo(
                resolved, tpl_root, project_name, init_git
            )
        )
    )
