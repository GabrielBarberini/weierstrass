#!/usr/bin/env python3
"""Flag exhaustive negative enumeration in prose."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

DOC_SUFFIXES = {'.md', '.mdc', '.txt', '.rst'}

_RULE_SERIAL_NOT = 'serial_not'
_RULE_SERIAL_UNLIKE = 'serial_unlike'
_RULE_SERIAL_NOR = 'serial_nor'
_RULE_SERIAL_RATHER_THAN = 'serial_rather_than'
_RULE_SERIAL_AS_OPPOSED = 'serial_as_opposed'
_RULE_SERIAL_THIS_IS_NOT = 'serial_this_is_not'
_RULE_NEG_HEADING = 'negation_heading'
_RULE_NEG_BULLET_RUN = 'negation_bullet_run'
_SAMPLE_CAR = 'this is a car, not a bike, not a laptop, not a human being'

FRONTMATTER_RE = re.compile(r'\A---\n.*?\n---(?:\n|\Z)', re.DOTALL)
FENCE_RE = re.compile(
    r'(?ms)^[ \t]{0,3}(`{3,}|~{3,})[^\n]*\n.*?^[ \t]{0,3}\1[ \t]*$'
)
INLINE_CODE_RE = re.compile(r'(?<!`)(`+)(?!`)(?:.+?)(?<!`)\1(?!`)', re.DOTALL)
RST_DIRECTIVE_RE = re.compile(
    r'(?ms)^[ \t]*\.\. (?:code-block|code|sourcecode)::[^\n]*\n'
    r'(?:[ \t]*:[^\n]+\n)*'
    r'(?:[ \t]*\n)?'
    r'(?:[ \t]+\S[^\n]*\n|[ \t]*\n)*'
)
RST_LITERAL_RE = re.compile(
    r'(?m)(?<=::)[ \t]*\n(?:[ \t]*\n)((?:[ \t]+[^\n]*\n)+)'
)
HEADING_RE = re.compile(r'^(#{1,6})\s+(.*\S)\s*$')
BULLET_RE = re.compile(r'^(\s*)([-*+]|\d+\.)\s+(.*\S)\s*$')

HEADING_CATALOG_RE = re.compile(
    r"(?i)\b(what\s+(this|it)\s+is\s+not|what\s+it'?s\s+not|this\s+is\s+not)\b"
)
NEG_BULLET_RE = re.compile(
    r"(?i)^(not\b|this\s+is\s+not\b|it\s+is\s+not\b|it'?s\s+not\b|"
    r'do\s+not\s+confuse\b|unlike\b|rather\s+than\b)'
)
NOT_ITEM_RE = re.compile(r'(?i)(?:,|;|—|--|\band\b)\s+not\s+(?:a|an|the\s+)?')
THIS_IS_NOT_RE = re.compile(r"(?i)\b(?:this|it|that)\s+(?:is|are|'s)\s+not\b")
UNLIKE_RE = re.compile(r'(?i)\bunlike\b')
NOR_RE = re.compile(r'(?i)\bnor\b')
RATHER_THAN_RE = re.compile(r'(?i)\brather\s+than\b')
AS_OPPOSED_RE = re.compile(r'(?i)\bas\s+opposed\s+to\b')

SENTENCE_SPLIT_RE = re.compile(r'(?<=[.!?])\s+|\n+')
_SERIAL_RULES = (
    (UNLIKE_RE, _RULE_SERIAL_UNLIKE),
    (NOR_RE, _RULE_SERIAL_NOR),
    (RATHER_THAN_RE, _RULE_SERIAL_RATHER_THAN),
    (AS_OPPOSED_RE, _RULE_SERIAL_AS_OPPOSED),
)


def mask(match: re.Match[str]) -> str:
    return re.sub(r'[^\n]', ' ', match.group(0))


def protect(text: str) -> str:
    text = FRONTMATTER_RE.sub(mask, text)
    text = FENCE_RE.sub(mask, text)
    text = RST_DIRECTIVE_RE.sub(mask, text)
    text = RST_LITERAL_RE.sub(mask, text)
    return INLINE_CODE_RE.sub(mask, text)


def collapse(text: str) -> str:
    return re.sub(r'\s+', ' ', text).strip()


def _is_doc_file(path: Path) -> bool:
    return path.is_file() and path.suffix.lower() in DOC_SUFFIXES


def iter_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            files.extend(p for p in sorted(path.rglob('*')) if _is_doc_file(p))
        elif path.is_file():
            files.append(path)
        else:
            print(f'error: not found: {raw}', file=sys.stderr)
            sys.exit(2)
    return files


def check_sentence(sentence: str) -> str | None:
    stripped = sentence.strip()
    if NOT_ITEM_RE.search(stripped):
        return _RULE_SERIAL_NOT
    for pattern, rule_name in _SERIAL_RULES:
        if len(pattern.findall(stripped)) >= 2:
            return rule_name
    return None


def check_paragraph(paragraph: str) -> str | None:
    if len(THIS_IS_NOT_RE.findall(paragraph)) >= 2:
        return _RULE_SERIAL_THIS_IS_NOT
    return None


def join_lines(buf: list[tuple[int, str]]) -> tuple[str, list[int]]:
    parts: list[str] = []
    char_lines: list[int] = []
    for i, (lineno, text) in enumerate(buf):
        if i:
            parts.append(' ')
            char_lines.append(lineno)
        parts.append(text)
        char_lines.extend([lineno] * len(text))
    return ''.join(parts), char_lines


def sentences_with_lines(buf: list[tuple[int, str]]) -> list[tuple[int, str]]:
    joined, char_lines = join_lines(buf)
    found: list[tuple[int, str]] = []
    offset = 0
    for piece in SENTENCE_SPLIT_RE.split(joined):
        idx = joined.find(piece, offset)
        if idx < 0:
            continue
        sentence = piece.strip()
        if sentence:
            lead = len(piece) - len(piece.lstrip())
            pos = min(idx + lead, max(len(char_lines) - 1, 0))
            lineno = char_lines[pos] if char_lines else buf[0][0]
            found.append((lineno, sentence))
        offset = idx + len(piece)
    return found


def check_prose(
    lineno: int, text: str, hits: list[tuple[int, str, str]]
) -> None:
    rule = check_paragraph(text)
    if rule:
        hits.append((lineno, rule, collapse(text)))
    rule = check_sentence(text)
    if rule:
        hits.append((lineno, rule, collapse(text)))


def _find_negation_headings(lines: list[str]) -> list[tuple[int, str, str]]:
    found: list[tuple[int, str, str]] = []
    for lineno, line in enumerate(lines, start=1):
        heading = HEADING_RE.match(line)
        if heading and HEADING_CATALOG_RE.search(heading.group(2)):
            found.append((lineno, _RULE_NEG_HEADING, collapse(line)))
    return found


def _flush_para(
    buf: list[tuple[int, str]], hits: list[tuple[int, str, str]]
) -> None:
    if not buf:
        return
    paragraph = ' '.join(text for _, text in buf)
    rule = check_paragraph(paragraph)
    if rule:
        hits.append((buf[0][0], rule, collapse(paragraph)))
    for lineno, sentence in sentences_with_lines(buf):
        sent_rule = check_sentence(sentence)
        if sent_rule:
            hits.append((lineno, sent_rule, collapse(sentence)))
    buf.clear()


def _flush_bullets(
    bullet_run: list[tuple[int, str]], hits: list[tuple[int, str, str]]
) -> None:
    if len(bullet_run) >= 2:
        first_line = bullet_run[0][0]
        snippet = '; '.join(text for _, text in bullet_run[:4])
        hits.append((first_line, _RULE_NEG_BULLET_RUN, collapse(snippet)))
    bullet_run.clear()


def _process_line(
    lineno: int,
    line: str,
    buf: list[tuple[int, str]],
    bullet_run: list[tuple[int, str]],
    hits: list[tuple[int, str, str]],
) -> None:
    bullet = BULLET_RE.match(line)
    if bullet:
        _flush_para(buf, hits)
        body = bullet.group(3)
        check_prose(lineno, body, hits)
        if NEG_BULLET_RE.search(body):
            bullet_run.append((lineno, body))
        else:
            _flush_bullets(bullet_run, hits)
        return
    _flush_bullets(bullet_run, hits)
    stripped = line.strip()
    if not stripped or HEADING_RE.match(line):
        _flush_para(buf, hits)
        return
    buf.append((lineno, stripped))


def _dedupe_hits(
    hits: list[tuple[int, str, str]],
) -> list[tuple[int, str, str]]:
    hits.sort(key=lambda h: (h[0], h[1]))
    deduped: list[tuple[int, str, str]] = []
    seen: set[tuple[int, str, str]] = set()
    for hit in hits:
        if hit not in seen:
            seen.add(hit)
            deduped.append(hit)
    return deduped


def check_text(text: str) -> list[tuple[int, str, str]]:
    """Return (line, rule, snippet) hits. Lines are 1-based."""
    lines = protect(text).splitlines()
    hits = _find_negation_headings(lines)
    buf: list[tuple[int, str]] = []
    bullet_run: list[tuple[int, str]] = []
    for lineno, line in enumerate(lines, start=1):
        _process_line(lineno, line, buf, bullet_run, hits)
    _flush_para(buf, hits)
    _flush_bullets(bullet_run, hits)
    return _dedupe_hits(hits)


def emit(path: str, hits: list[tuple[int, str, str]], as_json: bool) -> None:
    if as_json:
        return
    for lineno, rule, snippet in hits:
        print(f'{path}:{lineno}: {rule}: {snippet}')


SelfTestCase = tuple[str, bool, str | None] | tuple[str, bool, str | None, int]

SELF_TESTS: list[SelfTestCase] = [
    (_SAMPLE_CAR, True, _RULE_SERIAL_NOT),
    ('This is a skill, not a Cursor rule.', True, _RULE_SERIAL_NOT),
    ('this is a car, not a bike', True, _RULE_SERIAL_NOT),
    ('The token is not stored.', False, None),
    (
        '---\ndescription: Use when the user mentions "not a, not a"\n---\n\n'
        'The token is not stored.\n',
        False,
        None,
    ),
    ('Clients MUST NOT persist credentials.', False, None),
    (
        'Clients MUST NOT cache data; unlike a database, unlike a file store, '
        'it is ephemeral.',
        True,
        _RULE_SERIAL_UNLIKE,
    ),
    (
        'This is not a tutorial. This is not a blog post. '
        'This is a reference.',
        True,
        _RULE_SERIAL_THIS_IS_NOT,
    ),
    (
        'Unlike a bike, unlike a laptop, it is a car.',
        True,
        _RULE_SERIAL_UNLIKE,
    ),
    ('Not a bike, not a laptop', True, _RULE_SERIAL_NOT),
    ('# What this is not\n', True, _RULE_NEG_HEADING),
    (
        '- Not a bike\n- Not a laptop\n- Not a human being\n',
        True,
        _RULE_NEG_BULLET_RUN,
    ),
    ('- This is a car, not a bike, not a laptop\n', True, _RULE_SERIAL_NOT),
    (
        f'Fine sentence.\n{_SAMPLE_CAR.capitalize()}\n',
        True,
        _RULE_SERIAL_NOT,
        2,
    ),
    ('Use `not a, not b` in the matcher.\n', False, None),
    (
        'See `not a bike, not a laptop, not a human being` in the matcher.\n',
        False,
        None,
    ),
    ('Use ``not a, not b`` in the matcher.\n', False, None),
    (f'```\n{_SAMPLE_CAR}\n```\n', False, None),
    (f'~~~~\n{_SAMPLE_CAR}\n~~~~\n', False, None),
    (f'````\n{_SAMPLE_CAR}\n````\n', False, None),
    (f'.. code-block:: text\n\n    {_SAMPLE_CAR}\n', False, None),
]


def _check_self_test_case(case: SelfTestCase) -> bool:
    source, expect_hit, expect_rule = case[0], case[1], case[2]
    expect_line = case[3] if len(case) > 3 else None
    hits = check_text(source)
    got = bool(hits)
    if got != expect_hit:
        print(
            f'FAIL expect_hit={expect_hit} got={got}: {source!r}',
            file=sys.stderr,
        )
        return False
    if expect_rule and all(rule != expect_rule for _, rule, _ in hits):
        print(
            f'FAIL expect_rule={expect_rule} got={hits}: {source!r}',
            file=sys.stderr,
        )
        return False
    if expect_line is not None and all(
        line != expect_line for line, _, _ in hits
    ):
        print(
            f'FAIL expect_line={expect_line} got={hits}: {source!r}',
            file=sys.stderr,
        )
        return False
    return True


def self_test() -> int:
    failed = sum(1 for case in SELF_TESTS if not _check_self_test_case(case))
    if failed:
        print(f'{failed} self-test(s) failed', file=sys.stderr)
        return 1
    print(f'{len(SELF_TESTS)} self-tests passed')
    return 0


def _record_hits(
    label: str,
    text: str,
    as_json: bool,
    reports: list[dict[str, Any]],
) -> bool:
    hits = check_text(text)
    emit(label, hits, as_json)
    reports.append(
        {
            'path': label,
            'hits': [
                {'line': line, 'rule': rule, 'snippet': snippet}
                for line, rule, snippet in hits
            ],
        }
    )
    return bool(hits)


def main() -> int:
    parser = argparse.ArgumentParser(
        description='Flag exhaustive negative enumeration in prose.'
    )
    parser.add_argument(
        'paths',
        nargs='*',
        help='files or directories; omit or - for stdin',
    )
    parser.add_argument(
        '--json', action='store_true', help='machine-readable output'
    )
    parser.add_argument(
        '--self-test', action='store_true', help='run built-in checks'
    )
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    reports: list[dict[str, Any]] = []
    failed = False
    if not args.paths or args.paths == ['-']:
        failed = _record_hits('stdin', sys.stdin.read(), args.json, reports)
    else:
        for path in iter_files(args.paths):
            text = path.read_text(encoding='utf-8')
            if _record_hits(str(path), text, args.json, reports):
                failed = True

    if args.json:
        json.dump(reports, sys.stdout, indent=2)
        sys.stdout.write('\n')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
