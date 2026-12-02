"""Soft-404 fingerprinting: challenge pages and SPA catch-alls.

Such pages answer every path with the same skeleton plus per-request tokens
(nonces, timestamps, random loader names, the path itself). Normalizing those
tokens away makes responses comparable by structure, not by bytes.
"""
import re
from urllib.parse import urlsplit

_SOFT_HEX = re.compile(r'[0-9a-f]{16,}', re.I)
_SOFT_ALNUM = re.compile(r'[A-Za-z0-9_.\-/]{10,}')
_SOFT_DIGITS = re.compile(r'\d{4,}')


def normalize(body: bytes, url: str) -> str:
    """Normalize a response body to its structural skeleton."""
    text = body.decode('utf-8', errors='replace')
    if url:
        text = text.replace(url, 'U')
        path = urlsplit(url).path
        if path and path != '/':
            text = text.replace(path, 'U')
    # Token-level substitutions first: digit runs inside hex/nonces must not
    # shatter them into unmatched fragments.
    text = _SOFT_HEX.sub('T', text)
    text = _SOFT_ALNUM.sub('T', text)
    text = _SOFT_DIGITS.sub('#', text)
    return text


def similar(a: str, b: str) -> bool:
    """True when two normalized skeletons are the same page shape (>=95%)."""
    if not a or not b:
        return False
    if abs(len(a) - len(b)) > 0.2 * max(len(a), len(b)):
        return False
    if len(a) > 65536:
        a, b = a[:65536], b[:65536]
    import difflib
    return difflib.SequenceMatcher(None, a, b).ratio() >= 0.95
