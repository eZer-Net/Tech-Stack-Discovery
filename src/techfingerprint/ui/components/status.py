"""Tool status cards and installation progress blocks."""
from __future__ import annotations

from collections.abc import Mapping, Sequence

from techfingerprint.shared.models import ToolStatus
from techfingerprint.ui.console import ConsoleBlock, _wrap, colorize, safe

_STATUS_LABELS = {"system": "found in system", "local": "found locally", "missing": "not found", "failed": "found but not runnable"}


def print_tool_cards(statuses: Sequence[ToolStatus], descriptions: Mapping[str, str]) -> None:
    """One semantic group per tool: verdict line, path, task, diagnostics."""
    name_width = max((len(safe(s.name)) for s in statuses), default=0)
    with ConsoleBlock('TOOLS CHECK') as block:
        for index, item in enumerate(statuses):
            ok = item.status in {"system", "local"}
            icon = colorize('✓' if ok else '✗', 'green' if ok else 'red')
            version = f'  v{item.version}' if item.version else ''
            block.raw(f'{icon} {safe(item.name).ljust(name_width)}{version}')
            source = _STATUS_LABELS.get(item.status, item.status)
            if item.path:
                block.field('Path', f'{item.path} ({source})', indent=2)
            else:
                block.field('Path', '-', indent=2)
            task = descriptions.get(item.name, '-')
            column = 2 + len('Task') + 3
            pieces = _wrap(safe(task), column)
            block.field('Task', pieces[0] if pieces else '-', indent=2)
            for piece in pieces[1:]:
                block.text(piece, indent=column)
            if item.version and item.message:
                block.field('Probe', item.message, indent=2, role='gray')
            if not ok:
                block.field('Reason', item.message or source, indent=2,
                            role='red' if item.status == 'failed' else 'gray')
            if index < len(statuses) - 1:
                block.blank()


def print_install_start(name: str, description: str) -> None:
    with ConsoleBlock("TOOLS INSTALL / " + name) as block:
        block.fields(('Task', description), ('Status', 'preparing'))


def print_install_result(status: ToolStatus) -> None:
    ok = status.status in {"system", "local"}
    with ConsoleBlock("TOOLS INSTALL RESULT / " + status.name) as block:
        block.field('Status', _STATUS_LABELS.get(status.status, status.status),
                    role='green' if ok else 'red')
        block.field('Path', status.path or '-')
        if status.version:
            block.field('Probe', status.version)
        if status.message:
            block.field('Reason', status.message, role='red' if not ok else None)
