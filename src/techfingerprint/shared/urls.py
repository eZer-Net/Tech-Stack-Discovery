"""Neutral URL normalization and classification helpers.

Pure string-level functions with no I/O and no policy: every service may use
them. ``SCHEMES`` maps web schemes to their default ports; ``origin`` validates
that a URL is a usable web endpoint and returns its (scheme, host, port)
identity; ``normalize_url`` and ``public_url`` produce canonical forms.
``is_dependency_content`` classifies response content eligible to provide
dependency evidence — it is content-shape knowledge, not scope policy.
"""
from urllib.parse import urlsplit, urlunsplit

SCHEMES = {'http': 80, 'https': 443, 'ws': 80, 'wss': 443}


def origin(url):
    p = urlsplit(url)
    if p.scheme not in SCHEMES or not p.hostname or p.username is not None or (p.password is not None) or any((ord(c) < 32 for c in url)) or (p.port == 0):
        raise ValueError('Invalid web endpoint')
    return (p.scheme, p.hostname.lower(), p.port or SCHEMES[p.scheme])


def normalize_url(url):
    scheme, host, port = origin(url)
    p = urlsplit(url)
    h = f'[{host}]' if ':' in host else host
    if port != SCHEMES[scheme]:
        h += f':{port}'
    return urlunsplit((scheme, h, p.path or '/', p.query, ''))


def public_url(url):
    p = urlsplit(normalize_url(url))
    return urlunsplit((p.scheme, p.netloc, p.path, '', ''))


def is_dependency_content(url, mime):
    """Only eligible content can provide dependency evidence or new links.

    Source maps are JSON by construction, but static hosts often label them
    ``binary/octet-stream``; the ``.map`` extension decides for them (a
    mislabeled HTML catch-all body is still refused).
    """
    if urlsplit(url).path.lower().endswith('.map'):
        return 'html' not in mime
    return ('javascript' in mime or 'ecmascript' in mime or 'css' in mime
            or 'json' in mime or 'manifest' in mime
            or mime.startswith('application/vnd.techstack.source+')) and 'html' not in mime
