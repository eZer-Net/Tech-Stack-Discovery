"""Framed block helpers: generic text blocks, issues, environment checks,
yes/no prompts."""
from __future__ import annotations

from collections.abc import Iterable, Sequence

from techfingerprint.ui.console import ConsoleBlock, feedback, prompt


def print_block(title: str, lines: Iterable[object]) -> None:
    """Backward-compatible passthrough rendering through the renderer."""
    with ConsoleBlock(title) as block:
        for line in lines:
            for part in str(line).splitlines() or ['']:
                block.text(part)


def ask_yes_no(label: str, *, default: bool) -> bool:
    """Yes/no request in the unified prompt style: the label prints after
    any frame has closed, at column 0, with the answer on the next line."""
    suffix = '(Y/n)' if default else '(y/N)'
    while True:
        value = prompt(f'{label} {suffix}').strip().lower()
        if not value:
            return default
        if value in {'y', 'yes'}:
            return True
        if value in {'n', 'no'}:
            return False
        feedback('Enter y or n.')


def print_issues(issues: Iterable[object]) -> None:
    print_block("INPUT VALIDATION", issues)


def print_python_check(interpreter: str, issues: Sequence[str]) -> None:
    """Environment check block; keeps every diagnostic on failure."""
    with ConsoleBlock('PYTHON CHECK') as block:
        block.fields(('Interpreter', interpreter), ('Runtime', 'All modules available' if not issues else ''))
        for issue in issues:
            block.error(issue)
