"""Console views of the environment checks.

PYTHON CHECK, the tool cards and the INSTALLATION REQUIRED frame. The
application layer calls these views instead of UI components directly,
so readiness rendering is redesigned inside ``ui`` only. Exit-code logic
stays in ``app/bootstrap.py``.
"""
from techfingerprint.ui.components.block import print_block, print_python_check
from techfingerprint.ui.components.status import print_tool_cards


def python_check(executable, issues) -> None:
    """``PYTHON CHECK`` block; keeps every diagnostic on failure."""
    print_python_check(executable, issues)


def tool_cards(statuses, descriptions) -> None:
    """``TOOLS CHECK`` block: one semantic group per tool."""
    print_tool_cards(statuses, descriptions)


def installation_required(missing) -> None:
    """``INSTALLATION REQUIRED`` frame listing the absent tools."""
    print_block('INSTALLATION REQUIRED', [*(f'Missing tool: {name}' for name in missing),
                                          'Run ./install.sh, then start the project again.'])
