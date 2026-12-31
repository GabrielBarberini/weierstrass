"""Command-line interface (IO boundary) for the weierstrass meta software
factory."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from returns.io import IOSuccess
from returns.unsafe import unsafe_perform_io

from . import minter, scaffolder


def _resolve_template_root(package_dir: Path) -> Path:
    bundled = package_dir / '_template'
    if (bundled / '.github').is_dir():
        return bundled
    return package_dir.parents[1]


def _default_template_root() -> Path:
    return _resolve_template_root(Path(__file__).resolve().parent)


def _load_verifier(repo_root: Path) -> tuple[Any, Any]:
    scripts_dir = str((repo_root / '.github/workflows/scripts').resolve())
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    from agent_verification import (  # type: ignore[import-not-found]
        runner,
        topos_gate,
    )

    return runner, topos_gate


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

    ver_p = sub.add_parser(
        'verify', help='Run trusted-base offline verification ratchets.'
    )
    ver_p.add_argument('--repo-root', default='.')
    ver_p.add_argument('--base-rev', default='HEAD')
    ver_p.add_argument('--head-rev', default='HEAD')
    ver_p.add_argument('--output', default='agent-verification.json')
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
    err = unsafe_perform_io(outcome.failure())
    print(f'Error: {err}', file=sys.stderr)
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
    err = unsafe_perform_io(outcome.failure())
    print(f'Error: {err}', file=sys.stderr)
    return 1


def _cmd_topos(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    _, topos_gate = _load_verifier(target)
    py_files: list[str] = []
    for root in ('src', '.github/workflows/scripts'):
        base = target / root
        if base.exists():
            py_files.extend(
                p.relative_to(target).as_posix()
                for p in sorted(base.rglob('*.py'))
                if '__pycache__' not in p.parts
            )
    report = topos_gate.evaluate_repository_topos(
        target, sorted(set(py_files))
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"Project: {report['project_medal']} "
            f"({report['project_verdict']}) "
            f"over {report['file_count']} files"
        )
        for rel, entry in report['files'].items():
            print(f"  {entry['medal']:8s} {entry['verdict']:28s} {rel}")
    return 0 if report['project_medal'] == 'PLATINUM' else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    runner, _ = _load_verifier(repo_root)
    argv = [
        '--repo-root',
        str(repo_root),
        '--base-rev',
        args.base_rev,
        '--head-rev',
        args.head_rev,
        '--output',
        args.output,
        '--enforce-dependency-admission',
        '--enforce-complexity',
        '--enforce-topos',
        '--enforce-invariants',
        '--enforce-functional',
        '--enforce-interfaces',
        '--enforce-asymptotic',
    ]
    return int(runner.run_cli(argv))


def main(argv: list[str] | None = None) -> int:
    """Dispatch CLI subcommands."""
    args = _build_parser().parse_args(argv)
    if args.command == 'init':
        return _cmd_init(args)
    if args.command == 'mint':
        return _cmd_mint(args)
    if args.command == 'topos':
        return _cmd_topos(args)
    return _cmd_verify(args)
