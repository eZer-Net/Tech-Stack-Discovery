"""Translate raw evidence into bounded, page-oriented Dashboard notes.

Read-only use of artifact provenance; never fetch, execute or infer a page URL.
"""
import json
import re
from collections import defaultdict, deque
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from techfingerprint.infrastructure.configuration.paths import config_dir
from techfingerprint.shared.urls import public_url

_UNAVAILABLE = 'Not available (no referring page URL recorded)'
_DOCUMENT_MIMES = {'text/html', 'application/xhtml+xml', 'text/plain', 'text/xml', 'application/xml'}
_DOCUMENT_EXTENSIONS = {'.html', '.htm', '.txt', '.xml', '.xhtml'}
_REFERENCE_KINDS = {'script', 'link', 'static-resource', 'source-map', 'source-map-header', 'css-import', 'css-url', 'header-link'}


def _safe_url(value):
    try:
        return public_url(value) if isinstance(value, str) else None
    except (ValueError, TypeError):
        return None


def _document(row):
    url = _safe_url(row.get('url'))
    if not url or row.get('role', 'primary') != 'primary':
        return False
    part = urlsplit(url)
    if part.scheme in ('ws', 'wss'):
        return True
    ext = PurePosixPath(part.path).suffix.lower()
    mime = (row.get('contentType') or '').split(';')[0].lower()
    if row.get('source') in ('tls', 'source-map-embedded') or row.get('type') in {'javascript', 'css', 'source-maps', 'extracted-sources', 'json', 'manifests'}:
        return False
    if ext in {'.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.css', '.map', '.json', '.wasm'}:
        return False
    return mime in _DOCUMENT_MIMES or mime.endswith('+xml') or (not mime and ext in _DOCUMENT_EXTENSIONS)


class SourceNotesCatalog:
    def __init__(self, path=None):
        with (Path(path) if path is not None else config_dir() / 'source_notes.json').open(encoding='utf-8') as f:
            data = json.load(f)
        self.rules = data['rules']
        self.fallback = data['fallback']
        # Reject ambiguous or oversized catalog labels rather than emitting
        # malformed notes. Adding new rules requires no Python changes.
        ids = set()
        for rule in [*self.rules, self.fallback]:
            if rule['id'] in ids:
                raise ValueError(f"Duplicate source-notes rule: {rule['id']}")
            ids.add(rule['id'])
            for field in ('tool', 'method', 'javascript_method', 'html_method', 'css_method'):
                if field in rule and (not isinstance(rule[field], str) or not rule[field].strip()
                                      or len(rule[field]) > 300 or len(rule[field].splitlines()) != 1):
                    raise ValueError(f"Invalid source-notes {field}: {rule['id']}")
            if rule is not self.fallback and rule['match'] not in ('exact', 'prefix', 'regex'):
                raise ValueError(f"Invalid source-notes match: {rule['id']}")
            if rule.get('match') == 'regex':
                re.compile(rule['value'])

    def resolve(self, source):
        text = re.sub(r'\s+', ' ', source or '').strip()
        while text.startswith('Linked dependency: '):
            text = text[len('Linked dependency: '):]
        for rule in self.rules:
            if (rule['match'] == 'exact' and text == rule['value']) or (rule['match'] == 'prefix' and text.startswith(rule['value'])) or (rule['match'] == 'regex' and re.match(rule['value'], text)):
                return rule
        return self.fallback


class ArtifactProvenance:
    """Use the existing journal and explicit references, scoped to each service."""
    def __init__(self, artifact_urls=None, inventory=None, references=None):
        self.rows = {r['id']: r for r in (inventory or [])}
        for aid, url in (artifact_urls or {}).items():
            self.rows.setdefault(aid, {'id': aid, 'url': url})
        self.by_service = defaultdict(list)
        self.reverse = defaultdict(list)
        for row in self.rows.values():
            self.by_service[row.get('serviceId')].append(row)
        for ref in references or []:
            if ref.get('kind') in _REFERENCE_KINDS and ref.get('decision') in {'queued', 'queued-dependency', 'offline-observation'}:
                self.reverse[(ref.get('serviceId'), _safe_url(ref.get('url')))].append(ref.get('sourceArtifact'))
        self.cache = {}

    def page(self, aid):
        if aid in self.cache:
            return self.cache[aid]
        initial = self.rows.get(aid)
        if not initial:
            return None
        service = initial.get('serviceId')
        asset = initial.get('assetId')
        queue = deque([aid])
        visited = set()
        found = None
        while queue:
            current = queue.popleft()
            if current in visited:
                continue
            visited.add(current)
            row = self.rows.get(current)
            if not row or row.get('serviceId') != service or row.get('assetId') != asset:
                continue
            if _document(row):
                found = row
                break
            parent = row.get('discoveredFrom')
            if parent:
                queue.append(parent)
            # HAR has no parent IDs. Only explicitly recorded resource links
            # can provide a referring page, never a guessed site root.
            if row.get('source') == 'har':
                queue.extend(self.reverse.get((service, _safe_url(row.get('url'))), []))
        self.cache[aid] = found
        return found

    def location(self, e, rule):
        row = self.rows.get(e.artifact_id, {})
        if rule['kind'] == 'service':
            host = e.asset_value
            if e.port is not None:
                host = f'[{host}]' if ':' in host else host
                host = f'{host}:{e.port}/{e.protocol}'
            return host, 'service', row
        if rule['kind'] == 'artifact' and _safe_url(row.get('url')):
            return _safe_url(row['url']), 'direct', row
        if rule['kind'] == 'summary':
            # Representative actual response, not a claim that the whole
            # multi-response summary was derived from this one URL.
            candidates = [r for r in self.by_service.get(e.service_id, [])
                          if r.get('assetId') == e.asset_id and _document(r)
                          and r.get('source') in ('http', 'har')
                          and r.get('securityObservation', {}).get('assessment') == 'observed']
            if candidates:
                return _safe_url(candidates[0]['url']), 'summary', candidates[0]
        if e.artifact_id:
            page = self.page(e.artifact_id)
            if page:
                return _safe_url(page['url']), 'direct' if page['id'] == e.artifact_id or page['url'] == row.get('url') else 'linked', row
            # A raw URL alone is insufficient to claim a document if its
            # content type/provenance is unknown; never substitute the seed.
            return _UNAVAILABLE, 'unknown', row
        # Asset-level evidence is not necessarily a web observation.
        return _UNAVAILABLE, 'unknown', row


def describe_finding(source):
    """Compatibility helper: return the catalog detector and method."""
    rule = SourceNotesCatalog().resolve(source)
    return rule['tool'], rule['method']


def _method(rule, row, context, source):
    mime = row.get('contentType', '').lower()
    kind = row.get('type')
    method = rule['method']
    if rule.get('include_catalog_detail'):
        # Только проверенные анализаторы используют эти префиксы и передают описание правила.
        text = source.removeprefix('Linked dependency: ').removeprefix(rule['value'])
        detail = ' '.join(text.split())[:240]
        if detail:
            if rule['id'] == 'websocket_subprotocol':
                method += f' ({detail})'
            elif rule['id'] == 'documented_header':
                method = f'{detail} response-header fingerprint'
            else:
                method = detail
    if kind == 'javascript' or 'javascript' in mime or 'ecmascript' in mime or mime.endswith(('+js', '+mjs', '+cjs', '+ts', '+tsx', '+jsx')):
        method = rule.get('javascript_method', method)
    elif 'html' in mime:
        method = rule.get('html_method', method)
    elif kind == 'css' or mime == 'text/css':
        method = rule.get('css_method', method)
    if row.get('source') == 'har' and rule['id'] == 'http_protocol':
        method = 'HTTP protocol version recorded in a HAR response'
    if context == 'linked':
        if rule['kind'] == 'header':
            method += ' (linked resource response)'
        elif rule['kind'] == 'protocol':
            method += ' (linked resource connection)'
        else:
            method += ' (resource linked from the page)'
    if row.get('source') == 'source-map-embedded':
        method += ' (embedded source-map content)'
    if context == 'summary':
        method += ' (representative URL shown)'
    return method


def compose_source(items, catalog, provenance, scores, version, limit=1000):
    """One representative observation; full evidence remains in the journal."""
    candidates = []
    for index, e in enumerate(items):
        rule = catalog.resolve(e.source)
        where, context, row = provenance.location(e, rule)
        method = _method(rule, row, context, e.source)
        # Keep the same confidence semantics; among equally strong evidence
        # prefer the exported version and a known location. Stable tie order.
        page = provenance.page(e.artifact_id) if e.artifact_id else row
        status = (page or {}).get('statusCode')
        successful = isinstance(status, int) and 200 <= status < 300
        rank = (scores[e.confidence], bool(version and e.version == version),
                context != 'unknown', rule['id'] != 'unknown', successful,
                bool(rule.get('include_catalog_detail')), -index)
        candidates.append((rank, where, rule['tool'], method))
    _, where, tool, method = max(candidates, key=lambda x: x[0])
    prefix, middle, suffix = 'Where detected: ', '\nDetected by: ', '\nDetection method: '
    # Do not cut a URL or accidentally remove one of the three labels.
    remaining = limit - len(prefix + middle + tool + suffix + method)
    if len(where) > remaining:
        where = 'Not displayed (URL exceeds report limit)'
    return prefix + where + middle + tool + suffix + method
