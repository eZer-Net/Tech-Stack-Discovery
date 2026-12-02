"""Collection stage view: one navigation step per block.

The data comes from the collection service; this view only decides how the
step looks on screen. Reference decisions, file types and truncation limits
are display buckets, not collection policy.
"""
from __future__ import annotations

import re

from techfingerprint.ui.console import ConsoleBlock, _wrap, colorize, format_depth, http_label, http_role, safe

# Reference decisions grouped for the REFERENCES summary. Each existing
# decision keeps its own display bucket; unknown decisions render verbatim.
_DECISION_LABELS = {
    'queued': 'Queued',
    'queued-dependency': 'Queued',
    'duplicate': 'Duplicates',
    'observe-only': 'Observe-only',
    'outside-origin': 'Out of scope',
    'depth-limit': 'Depth-limited',
    'artifact-depth-limit': 'Artifact-depth-limited',
    'point-url': 'Point-only',
    'error-response': 'Failed',
    'queue-limit': 'Queue-limited',
    'probe-budget-limit': 'Probe-limited',
    'offline-observation': 'Observations',
}
_NON_QUEUED_ORDER = ('duplicate', 'observe-only', 'outside-origin', 'depth-limit',
                     'artifact-depth-limit', 'point-url', 'error-response',
                     'queue-limit', 'probe-budget-limit', 'offline-observation')
_LIST_LIMIT = 6
_FILE_TYPE_NAMES = {
    'js': 'JavaScript', 'mjs': 'JavaScript', 'cjs': 'JavaScript', 'css': 'CSS',
    'map': 'Source map', 'json': 'JSON', 'webmanifest': 'Manifest',
    'svg': 'Image', 'png': 'Image', 'jpg': 'Image', 'jpeg': 'Image', 'gif': 'Image',
    'webp': 'Image', 'avif': 'Image', 'ico': 'Image', 'bmp': 'Image',
    'woff': 'Font', 'woff2': 'Font', 'ttf': 'Font', 'otf': 'Font', 'eot': 'Font',
    'mp4': 'Media', 'webm': 'Media', 'mp3': 'Media', 'ogg': 'Media', 'wav': 'Media', 'm4a': 'Media',
    'txt': 'Text', 'xml': 'XML', 'pdf': 'PDF', 'wasm': 'Wasm',
}
_FILE_SUFFIX = re.compile(r'\.(?:m?js|cjs|css|map|json|webmanifest|xml|svg|png|jpe?g|gif|webp|avif|ico|woff2?|ttf|otf|wasm|pdf|txt|mp4|webm|mp3|ogg)$', re.I)


def _file_type(url: str) -> str:
    suffix = url.split('?', 1)[0].rsplit('.', 1)[-1].lower()
    return _FILE_TYPE_NAMES.get(suffix, suffix.upper() or 'File')


def _file_name(url: str) -> str:
    return url.split('?', 1)[0].rsplit('/', 1)[-1] or url


def print_resource(url, depth, status, artifacts, references, note=None, *,
                   expanded=True, page=True, max_depth=None,
                   redirect_target=None, redirect_action=None):
    """One navigation step: the page URL, its depth, HTTP result and the
    reference statistics grouped by decision.

    Console output is navigation only: page-like documents (html, txt,
    server-declared robots/sitemap) and noted events (redirects, stops,
    probe hits). Media, styles, scripts and other fetched files stay
    silent — their findings are recorded in references.jsonl, and the
    pages they lead to print their own blocks when navigated to.
    """
    if not page and not note:
        return
    with ConsoleBlock(url) as block:
        depth_value = f'{depth} / {format_depth(max_depth)}' if max_depth is not None else str(depth)
        block.fields(('Depth', depth_value), ('HTTP', http_label(status)),
                     roles={'HTTP': http_role(status)})
        if redirect_action:
            block.blank()
            block.section('REDIRECT')
            to_line = f'{redirect_target or "unknown target"} [{redirect_action}]'
            block.fields(('From', url), ('To', to_line), indent=2,
                         roles={'To': 'yellow' if redirect_action != 'follow' else None})
        shown_note = note
        if shown_note and redirect_action and str(shown_note).startswith('Redirect: '):
            shown_note = None  # rendered as the REDIRECT section above
        if shown_note:
            block.blank()
            if str(shown_note).startswith('HTTP collection: '):
                block.error(shown_note)
            elif str(shown_note) == 'HTTP 200: path probe hit':
                block.success('Path probe hit')
            elif status is not None and 300 <= status < 400:
                block.warning(shown_note)
            else:
                block.warning(shown_note)
        if page and status is not None:
            if references:
                buckets: dict[str, int] = {}
                for _, _, decision, _ in references:
                    label = _DECISION_LABELS.get(decision, decision)
                    buckets[label] = buckets.get(label, 0) + 1
                block.blank()
                block.section('REFERENCES')
                ordered = [('Found', len(references))]
                ordered += [(label, buckets[label]) for label in ('Queued', 'Duplicates', 'Observe-only', 'Out of scope')
                            if buckets.get(label)]
                ordered += [(label, count) for decision, label in _DECISION_LABELS.items()
                            if (count := buckets.get(label)) and label not in ('Queued', 'Duplicates', 'Observe-only', 'Out of scope')]
                unknown = [label for label in buckets if label not in {name for name, _ in ordered}]
                ordered += [(label, buckets[label]) for label in unknown]
                block.fields(*ordered, indent=2)
                queued_nav, queued_dep = [], []
                for kind, path, decision, _child_depth in references:
                    if decision not in ('queued', 'queued-dependency') or kind in ('hostname', 'tls'):
                        continue
                    if _FILE_SUFFIX.search(path.split('?', 1)[0]):
                        queued_dep.append(path)
                    else:
                        queued_nav.append((kind, path))
                if queued_nav:
                    block.blank()
                    block.section('QUEUED NAVIGATION')
                    for _, path in queued_nav[:_LIST_LIMIT]:
                        block.added(path, indent=2)
                    if len(queued_nav) > _LIST_LIMIT:
                        block.text(f'… {len(queued_nav) - _LIST_LIMIT} more (references.jsonl)', indent=2, role='gray')
                if queued_dep:
                    block.blank()
                    block.section('QUEUED DEPENDENCIES')
                    if len(queued_dep) <= _LIST_LIMIT:
                        for path in queued_dep:
                            block.added(f'{_file_type(path)} : {_file_name(path)}', indent=2)
                    else:
                        counts: dict[str, int] = {}
                        for path in queued_dep:
                            counts[_file_type(path)] = counts.get(_file_type(path), 0) + 1
                        for type_name, count in counts.items():
                            block.text(f'{type_name} : {count}', indent=2)
                block.blank()
                block.text('Full references: references.jsonl', role='gray')
            elif expanded:
                block.blank()
                block.text('No references found', role='gray')
            elif not note:
                block.blank()
                block.text('Reference expansion skipped', role='gray')
