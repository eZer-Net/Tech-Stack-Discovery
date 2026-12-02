"""Visual theme: semantic color roles, palettes and terminal detection.

Colors are minimal and semantic (cyan titles, yellow prompts/warnings,
green success and 2xx, red errors and 4xx/5xx, gray secondary text). They
follow the existing NO_COLOR / FORCE_COLOR / TERM detection and drop to a
basic 16-color palette when the terminal does not advertise true color.
"""
from __future__ import annotations

import os
import sys

# Basic 16-color codes (macOS Terminal, Linux consoles, IDE terminals) and
# the true-color palette used when the terminal advertises 24-bit support.
BASIC = {'cyan': '36', 'yellow': '33', 'green': '32', 'red': '31', 'gray': '90'}
TRUECOLOR = {'cyan': '38;2;34;184;207', 'yellow': '38;2;228;188;114',
             'green': '38;2;134;217;147', 'red': '38;2;237;100;100',
             'gray': '38;2;156;163;175'}
RESET = "\033[0m"


def colors_enabled() -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR") not in {None, "", "0"}:
        return True
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    return bool(getattr(sys.stdout, "isatty", lambda: False)())


def truecolor() -> bool:
    colorterm = os.environ.get("COLORTERM", "").lower()
    return 'truecolor' in colorterm or '24bit' in colorterm


def colorize(value: str, role: str | None) -> str:
    """Wrap value in the semantic color for role; plain text when disabled."""
    if not role or not colors_enabled():
        return value
    code = (TRUECOLOR if truecolor() else BASIC).get(role)
    if code is None:
        return value
    return f"\033[{code}m{value}{RESET}"
