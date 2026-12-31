"""Command-line interface (IO boundary) for the weierstrass package."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from returns.io import IOSuccess
from returns.unsafe import unsafe_perform_io

from . import minter, scaffolder
from .audit import commands


def _resolve_template_root(package_dir: Path) -> Path:
    bundled = package_dir / '_template'
    if (bundled / '.weierstrass').is_dir():
        return bundled
    return package_dir.parents[1]


def _default_template_root() -> Path:
    return _resolve_template_root(Path(__file__).resolve().parent)


def _add_audit_parser(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    for name in ('audit', 'verify'):
        p = sub.add_parser(
            name, help='Run trusted-base offline verification ratchets.'
        )
        p.add_argument('--repo-root', default='.')
        p.add_argument('--base-rev', default='HEAD')
        p.add_argument('--head-rev', default='HEAD')
        p.add_argument('--only-tools', default='')
        p.add_argument('--output', default='agent-verification.json')
        p.add_argument('--sonar-issues', default='')
        p.add_argument(
            '--sonar-candidate', default='sonar-baseline-candidate.json'
        )
        p.add_argument('--allow-protected-edits', action='store_true')
        p.add_argument('--require-lean', action='store_true')
        for flag in (
            '--enforce-dependency-admission',
            '--enforce-complexity',
            '--enforce-semgrep',
            '--enforce-topos',
            '--enforce-invariants',
            '--enforce-functional',
            '--enforce-interfaces',
            '--enforce-asymptotic',
            '--enforce-crosshair',
            '--enforce-sonar',
        ):
            p.add_argument(flag, action='store_true')


def _add_aux_parsers(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    cov = sub.add_parser('coverage', help='Compare branch coverage export.')
    cov.add_argument('--repo-root', default='.')
    cov.add_argument(
        '--baseline', default='.weierstrass/branch-coverage-baseline.json'
    )
    cov.add_argument('--export', default='.coverage-out/coverage.json')

    cb = sub.add_parser(
        'codeql-bind', help='Bind CodeQL %%SRCROOT%% provenance.'
    )
    cb.add_argument('--sarif', required=True)
    cb.add_argument('--resolve-json', required=True)
    cb.add_argument('--checkout-root', default='.')
    cb.add_argument('--output', required=True)

    ce = sub.add_parser('codeql-enforce', help='Enforce CodeQL quality audit.')
    ce.add_argument('--repo-root', default='.')
    ce.add_argument('--sarif', required=True)
    ce.add_argument(
        '--policy', default='.github/codeql/fixture-dispositions.json'
    )
    ce.add_argument('--output', required=True)
    ce.add_argument('--analysis-failed', action='store_true')

    sf = sub.add_parser('sonar-fetch', help='Export SonarCloud issues JSON.')
    sf.add_argument('--project-key', required=True)
    sf.add_argument('--commit-sha', required=True)
    sf.add_argument('--branch', default=None)
    sf.add_argument('--pull-request', default=None)
    sf.add_argument('--output', required=True)
    sf.add_argument('--timeout-seconds', type=int, default=180)
    sf.add_argument('--poll-interval', type=int, default=10)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description='Meta software factory CLI.')
    sub = parser.add_subparsers(dest='command', required=True)

    init_p = sub.add_parser(
        'init', help='Scaffold a new self-verifying community project.'
    )
    init_p.add_argument('target_dir', nargs='?', default='.')
    init_p.add_argument('--name', default='')
    init_p.add_argument('--goal', default='')
    init_p.add_argument('--non-goal', action='append', default=[])
    init_p.add_argument('--maintainer', default='community-maintainer')
    init_p.add_argument('--template-root', default='')
    init_p.add_argument('--no-git', action='store_true')

    mint_p = sub.add_parser(
        'mint', help='Mint and seal deterministic baselines.'
    )
    mint_p.add_argument('--repo-root', default='.')
    mint_p.add_argument('--source-revision', default='0' * 40)
    mint_p.add_argument('--no-seal-crosshair', action='store_true')

    topos_p = sub.add_parser(
        'topos', help='Evaluate Topos 4-pillar medals across Python sources.'
    )
    topos_p.add_argument('path', nargs='?', default='.')
    topos_p.add_argument('--json', action='store_true')

    _add_audit_parser(sub)
    _add_aux_parsers(sub)
    return parser


def _resolve_init_inputs(
    args: argparse.Namespace,
) -> tuple[Path, str, str, Path]:
    target = Path(args.target_dir)
    name = args.name or target.resolve().name
    goal = args.goal or f'Build {name} within enforced weierstrass invariants.'
    tpl = (
        Path(args.template_root)
        if args.template_root
        else _default_template_root()
    )
    return target, name, goal, tpl


def _cmd_init(args: argparse.Namespace) -> int:
    target, name, goal, tpl = _resolve_init_inputs(args)
    outcome = scaffolder.run_scaffold_joint(
        target,
        name,
        goal,
        list(args.non_goal),
        args.maintainer,
        tpl,
        init_git=not args.no_git,
    )
    if isinstance(outcome, IOSuccess):
        created = unsafe_perform_io(outcome.unwrap())
        print(f'Scaffolded {name} at {created}')
        return 0
    print(f'Error: {unsafe_perform_io(outcome.failure())}', file=sys.stderr)
    return 1


def _cmd_mint(args: argparse.Namespace) -> int:
    outcome = minter.mint_repository_baselines(
        Path(args.repo_root),
        args.source_revision,
        seal_crosshair=not args.no_seal_crosshair,
    )
    if isinstance(outcome, IOSuccess):
        summary = unsafe_perform_io(outcome.unwrap())
        print(
            json.dumps(
                summary.model_dump(mode='json'), indent=2, sort_keys=True
            )
        )
        return 0
    print(f'Error: {unsafe_perform_io(outcome.failure())}', file=sys.stderr)
    return 1


def _emit_io_tuple(outcome: object) -> int:
    if isinstance(outcome, IOSuccess):
        rc, text = unsafe_perform_io(outcome.unwrap())
        if text:
            print(text)
        return int(rc)
    print(
        f'Error: {unsafe_perform_io(outcome.failure())}',  # type: ignore[attr-defined]
        file=sys.stderr,
    )
    return 1


def main(argv: list[str] | None = None) -> int:
    """Dispatch CLI subcommands."""
    args = _build_parser().parse_args(argv)
    if args.command == 'init':
        return _cmd_init(args)
    if args.command == 'mint':
        return _cmd_mint(args)
    dispatch = {
        'topos': commands.run_topos_cmd,
        'audit': commands.run_audit_cmd,
        'verify': commands.run_audit_cmd,
        'coverage': commands.run_coverage_cmd,
        'codeql-bind': commands.run_codeql_bind_cmd,
        'codeql-enforce': commands.run_codeql_enforce_cmd,
        'sonar-fetch': commands.run_sonar_fetch_cmd,
    }
    return _emit_io_tuple(dispatch[args.command](args))
