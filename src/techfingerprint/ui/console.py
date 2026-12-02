"""Low-level terminal renderer: frames, fields, wrapping, prompts, data safety.

Every frame (``┌─[ TITLE ]`` / ``│ content`` / ``└─``), field alignment,
CAPS sections, wrapping, color rules and the interactive request style live
here — the geometry constants below are the single source of the console
layout. Callers pass existing data; the renderer never touches network
code, scope, queues, analyzers or reports.

Console geometry: frames are indented from the terminal edge by
``BLOCK_INDENT`` spaces, content is padded ``CONTENT_PAD`` spaces after the
``│`` rule, and every frame opens and closes with a bare ``│`` breathing
line. Interactive requests are the exception: they print after the frame
has closed, unframed and at column 0, with the user's answer always on the
next line (see ``prompt()`` / ``feedback()``).
"""
from __future__ import annotations

import shutil
import sys
import textwrap
from collections.abc import Mapping

from techfingerprint.ui.theme import colorize

BLOCK_INDENT = 4   # spaces between the terminal edge and the frame
CONTENT_PAD = 2    # spaces between the │ rule and the content

# Common HTTP reason phrases for the ``HTTP : 200 OK`` display line. Display
# only: the numeric status in reports and logs never changes.
_HTTP_PHRASES = {
    200: 'OK', 201: 'Created', 202: 'Accepted', 204: 'No Content', 206: 'Partial Content',
    301: 'Moved Permanently', 302: 'Found', 303: 'See Other', 304: 'Not Modified',
    307: 'Temporary Redirect', 308: 'Permanent Redirect',
    400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found',
    405: 'Method Not Allowed', 408: 'Request Timeout', 410: 'Gone', 429: 'Too Many Requests',
    500: 'Internal Server Error', 501: 'Not Implemented', 502: 'Bad Gateway',
    503: 'Service Unavailable', 504: 'Gateway Timeout',
}


def http_label(status: int | None) -> str:
    """``200 OK``-style label; the number alone when the phrase is unknown."""
    if status is None:
        return 'No response'
    phrase = _HTTP_PHRASES.get(status)
    return f'{status} {phrase}' if phrase else str(status)


def http_role(status: int | None) -> str | None:
    """Semantic color of an HTTP status: green 2xx, yellow 3xx, red 4xx/5xx."""
    if status is None:
        return 'red'
    if 200 <= status < 300:
        return 'green'
    if 300 <= status < 400:
        return 'yellow'
    if 400 <= status < 600:
        return 'red'
    return None


def format_depth(value: int | None) -> str:
    """``unlimited`` for the no-limit sentinel (-1), plain number otherwise."""
    return 'unlimited' if value is None or value < 0 else str(value)


def safe(value: object) -> str:
    """Strip control characters from data so no ANSI fragment breaks the
    frame. Renderer-owned color codes are applied after this, never before."""
    return ''.join(c if c.isprintable() else '?' for c in str(value))


def _wrap(value: str, indent: int) -> list[str]:
    """Wrap to the terminal width without breaking URLs, paths or words.

    A token longer than the usable width stays on its own (overlong) line
    and is wrapped by the terminal itself; nothing is ever truncated.
    """
    prefix = BLOCK_INDENT + 1 + CONTENT_PAD + indent
    width = max(100, shutil.get_terminal_size().columns) - prefix
    pieces = textwrap.wrap(value, width=max(40, width),
                           break_long_words=False, break_on_hyphens=False,
                           replace_whitespace=False, drop_whitespace=True)
    return [piece for piece in pieces if piece.strip()] or ['']


def prompt(label: str, *, validate=None) -> str:
    """Interactive request, printed after the frame has closed, at column 0:

        Label (default: 5) >
        <the answer lands on the next line>

    A blank line separates the request from whatever is above. validate
    (when given) receives the raw line and returns (True, value) or
    (False, 'error text'); on a failed check the ✗ feedback prints under
    the answer and the request repeats.
    """
    while True:
        print(flush=True)
        print(colorize(f'{safe(label)} >', 'prompt'), flush=True)
        raw = input()
        if validate is None:
            return raw
        ok, result = validate(raw)
        if ok:
            return result
        feedback(result)


def feedback(message: object, *, ok: bool = False) -> None:
    """Out-of-frame reaction to a user's answer, at column 0: ✓ (ok) or ✗."""
    glyph, role = ('✓', 'green') if ok else ('✗', 'red')
    print(colorize(f'{glyph} {safe(message)}', role), flush=True)


class ConsoleBlock:
    """A framed console block. Use as a context manager or start()/end().

    The frame opens with a bare ``│`` breathing line after the title and
    closes with one before ``└─``, so content always sits between blank
    rules. The stream resolves to sys.stdout at emit time (unless
    overridden), so output capture via redirect_stdout works regardless of
    when the block object was constructed.
    """

    def __init__(self, title: object, *, stream=None):
        self.title = title
        self._stream = stream

    @property
    def stream(self):
        return self._stream if self._stream is not None else sys.stdout

    # ---------------------------------------------------------------- frame
    def start(self) -> None:
        edge = ' ' * BLOCK_INDENT
        print(f"\n{edge}┌─[ {colorize(safe(self.title), 'title')} ]", file=self.stream)
        self._emit('')

    def end(self) -> None:
        self._emit('')
        print(f"{' ' * BLOCK_INDENT}└─", file=self.stream, flush=True)

    def _emit(self, body: str) -> None:
        print(f"{' ' * BLOCK_INDENT}│{body}", file=self.stream)

    # --------------------------------------------------------------- lines
    def raw(self, value: str, *, indent: int = 0) -> None:
        """Emit a renderer-formatted line (already colorized) verbatim."""
        self._emit(f'{" " * (CONTENT_PAD + indent)}{value}')

    def text(self, value: object = '', *, indent: int = 0, role: str | None = None) -> None:
        """Plain content line(s); '' renders the bare ``│`` spacer."""
        body_value = safe(value)
        if not body_value:
            self._emit('')
            return
        pad = ' ' * (CONTENT_PAD + indent)
        for piece in _wrap(body_value, indent):
            self._emit(f'{pad}{colorize(piece, role)}')

    def fields(self, *pairs: tuple[object, object], indent: int = 0, roles: Mapping | None = None) -> None:
        """Aligned ``Name : Value`` group; names pad to the group's widest."""
        width = max((len(safe(name)) for name, _ in pairs), default=0)
        for name, value in pairs:
            self.field(name, value, indent=indent, width=width,
                       role=(roles or {}).get(name))

    def field(self, name: object, value: object, *, indent: int = 0, width: int | None = None, role: str | None = None) -> None:
        """One ``Name : Value`` line; long values wrap under the value column."""
        label = safe(name)
        pad = ' ' * (CONTENT_PAD + indent)
        column = label.ljust(width if width is not None else len(label)) + ' : '
        body_value = safe(value)
        if not body_value:
            self._emit(f'{pad}{column}')
            return
        prefix = BLOCK_INDENT + 1 + len(pad) + len(column)
        value_width = max(40, max(100, shutil.get_terminal_size().columns) - prefix - 2)
        pieces = textwrap.wrap(body_value, width=value_width,
                               break_long_words=False, break_on_hyphens=False)
        first = True
        for piece in (pieces or ['']):
            align = column if first else ' ' * len(column)
            self._emit(f'{pad}{align}{colorize(piece, role)}')
            first = False

    def section(self, title: str, *, indent: int = 0, blank_before: bool = False) -> None:
        """Inner subsection header, uppercase."""
        if blank_before:
            self._emit('')
        self._emit(f'{" " * (CONTENT_PAD + indent)}{safe(title).upper()}')

    def blank(self) -> None:
        self._emit('')

    def separator(self, *, indent: int = 0) -> None:
        """Thin inner rule between subsections (fixed, decoration only)."""
        self._emit(f'{" " * (CONTENT_PAD + indent)}{"─" * 44}')

    def success(self, message: object, *, indent: int = 0) -> None:
        self.text(f'✓ {safe(message)}', indent=indent, role='green')

    def warning(self, message: object, *, indent: int = 0) -> None:
        self.text(safe(message), indent=indent, role='yellow')

    def error(self, message: object, *, indent: int = 0) -> None:
        self.text(f'✗ {safe(message)}', indent=indent, role='red')

    def added(self, message: object, *, indent: int = 0, role: str | None = None) -> None:
        self.text(f'+ {safe(message)}', indent=indent, role=role)

    def __enter__(self) -> 'ConsoleBlock':
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.end()
