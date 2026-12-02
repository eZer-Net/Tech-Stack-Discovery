"""Validated local signatures with exact predicates and indexed file digests."""

from collections import defaultdict
from functools import lru_cache
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit
from xml.etree import ElementTree

from techfingerprint.infrastructure.configuration.paths import config_dir
from techfingerprint.services.analysis.analyzers.base import BaseAnalyzer, SEMVER
from techfingerprint.services.analysis.analyzers.catalog_script import observe_script
from techfingerprint.services.analysis.analyzers.markup import _MarkupParser, _artifact_kind


_CHANNELS = frozenset({'header', 'cookie', 'script', 'resource', 'meta', 'dom', 'inline',
                       'html', 'js', 'css', 'json', 'xml', 'url', 'mime', 'tls', 'websocket',
                       'source_map', 'package', 'module', 'loader', 'script_feature'})
_VALUE_PATTERNS = {'header_pattern': 'header', 'meta_pattern': 'meta'}
_CHANNELS |= set(_VALUE_PATTERNS) | {'title', 'embed', 'style', 'script_end', 'script_host',
                                   'server_component', 'relative_script'}
_MARKUP = {'script', 'resource', 'meta', 'dom', 'inline', 'module', 'loader', 'script_feature', 'title',
           'embed', 'style', 'script_end', 'script_host', 'relative_script'}
_REMOTE = {'script', 'resource', 'module', 'loader', 'embed', 'style', 'script_end', 'script_host'}
_ELEMENT = {'dom', 'script', 'resource', 'embed', 'style', 'script_end', 'script_host'}
_STRUCTURED = {'json', 'xml', 'tls', 'websocket', 'source_map', 'package'}
_TEXT = {'html', 'js', 'css'}
_DYNAMIC = _TEXT | {'inline'}
_MAX_BODY = 256 * 1024
_MAX_FILE = 8 * 1024 * 1024
_HASH = re.compile(r'[0-9a-f]{64}')
_VERSION = re.compile(SEMVER.replace('[0-9]+', r'(?:0|[1-9][0-9]*)'))
_BANNER_VERSION = r'[0-9]{1,8}(?:\.[0-9]{1,8}){0,7}'
_BANNER_TEXT = re.compile(r"[A-Za-z0-9 ._:/()+,!@&'\[\]-]*")
_BANNER_HEADERS = {'server', 'x-powered-by'}
_COMPONENT_NAME = r'[A-Za-z][A-Za-z0-9_.-]{1,79}'
_COMPONENT_TOKEN = rf'{_COMPONENT_NAME}(?:/[A-Za-z0-9_.+-]{{0,80}})?'
_APACHE_SERVER = re.compile(rf'Apache(?:/{_BANNER_VERSION})?(?:[ \t]+(?:{_COMPONENT_TOKEN}|\([^()\r\n]*\)))+')
_SERVER_ITEM = re.compile(rf'\([^()]*\)|{_COMPONENT_TOKEN}')
_RELATIVE_SCRIPT = re.compile(r'(?:[A-Za-z0-9_.-]+/)*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.m?js)')
_SCRIPT_HOST = re.compile(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+')
_DETAILED_CHANNELS = {'server_component', 'relative_script'}
_CATALOG_LABELS = {'rapid7-recog': 'Recog catalog signature: ',
                   'wappalyzer-local': 'Wappalyzer catalog signature: ',
                   'whatweb-local': 'WhatWeb catalog signature: '}
_PATH_ID = re.compile(r'[A-Za-z0-9_-]{4,128}')
_PATH_VERSION_SLOT = re.compile(r'(?:v|[a-z0-9][a-z0-9._-]{0,63}@)?\{version\}')
_JS_SUFFIXES = ('.js', '.mjs', '.cjs')
_BINARY_MEDIA = {'application/octet-stream', 'binary/octet-stream'}
_PACKAGE_CATEGORIES = {
    '@angular/core': 'framework', 'angular': 'framework', 'express': 'framework',
    'next': 'framework', 'nuxt': 'framework', 'preact': 'framework', 'react': 'framework',
    'svelte': 'framework', 'vue': 'framework', 'bootstrap': 'css_framework', 'tailwindcss': 'css_framework',
    '@babel/core': 'build_tools', '@babel/generator': 'build_tools', 'autoprefixer': 'build_tools',
    'esbuild': 'build_tools', 'eslint': 'build_tools', 'postcss': 'build_tools',
    'rollup': 'build_tools', 'terser': 'build_tools', 'vite': 'build_tools', 'webpack': 'build_tools',
    'npm': 'package_manager', 'pnpm': 'package_manager', 'yarn': 'package_manager',
    'playwright': 'testing', 'playwright-core': 'testing', 'tap': 'testing', 'vitest': 'testing',
    '@opentelemetry/api': 'observability', '@sentry/core': 'error_tracking', '@sentry/node': 'error_tracking',
    'debug': 'logging', 'pg': 'database_client', 'ws': 'websocket_library',
}


def _string(value, limit=160):
    return isinstance(value, str) and 0 < len(value) <= limit and value.isprintable()


def _source(value):
    if not _string(value, 400):
        return False
    try:
        parts = urlsplit(value)
        return (parts.scheme == 'https' and bool(parts.hostname) and parts.username is None
                and not parts.query and not parts.fragment)
    except ValueError:
        return False


def _asset_kind(artifact, mime, path):
    if mime in _BINARY_MEDIA:
        if path.endswith('.css'):
            return 'css'
        if path.endswith(_JS_SUFFIXES):
            return 'js'
    return _artifact_kind(artifact)


def _pattern(item):
    if (not isinstance(item, list) or len(item) != 3
            or not all(_string(v, 256) for v in item) or item[0] not in _CHANNELS):
        raise ValueError('Invalid fingerprint predicate')
    return tuple(item)


def value_pattern(channel, key, template):
    """Компилирует только литерал и один ограниченный числовой слот."""
    insensitive = template.startswith('(?i)')
    if insensitive:
        template = template[4:]
    prefix, slot, suffix = template.partition('{version}')
    if ((channel == 'header_pattern' and key not in _BANNER_HEADERS)
            or (channel == 'meta_pattern' and key != 'generator')
            or not _BANNER_TEXT.fullmatch(prefix) or not _BANNER_TEXT.fullmatch(suffix)
            or sum(c.isalnum() for c in prefix) < 3 or len(prefix) < 3
            or (slot and ((prefix[-1].isalnum() and not prefix.endswith((' v', '/v', '-v')))
                         or (suffix and suffix[0] in '.0123456789')))):
        raise ValueError('Invalid fingerprint value template')
    pattern = re.escape(prefix)
    if slot:
        pattern += f'(?P<version>{_BANNER_VERSION})' + re.escape(suffix)
    return prefix[:3].lower(), re.compile(pattern, re.I | re.ASCII if insensitive else re.ASCII)


class FingerprintCatalog:
    def __init__(self, products, packages):
        self.products = {}
        self.aliases = {}
        self.digests = {}
        self.keys = defaultdict(set)
        self.index = defaultdict(list)
        self.body_literals = defaultdict(set)
        self.paths = defaultdict(set)
        self.value_patterns = defaultdict(list)
        self.recog_headers = set()
        self.recog_version_prefixes = defaultdict(set)
        self.titles = set()
        self.generator_names = set()
        self.order = []
        for row in products:
            if not isinstance(row, dict):
                raise ValueError('Invalid fingerprint product')
            name = row.get('name')
            if (not _string(name) or name in self.products or not _source(row.get('source'))
                    or not _string(row.get('license')) or not _string(row.get('category'))
                    or ('origin' in row and not _string(row['origin']))
                    or row.get('confidence', 'likely') not in ('likely', 'certain', 'unsure')
                    or row.get('kind', 'product') not in ('product', 'format', 'protocol')):
                raise ValueError('Invalid fingerprint product')
            alternatives = row.get('patterns')
            if (not isinstance(alternatives, list) or len(alternatives) > 32
                    or any(not isinstance(group, list) or not 1 <= len(group) <= 16 for group in alternatives)):
                raise ValueError(f'Invalid fingerprint patterns: {name}')
            self.products[name] = row
            aliases = row.get('aliases', [])
            if not isinstance(aliases, list):
                raise ValueError(f'Invalid fingerprint aliases: {name}')
            for alias in (name, *aliases):
                if not _string(alias) or self.aliases.setdefault(alias.casefold(), name) != name:
                    raise ValueError(f'Conflicting fingerprint alias: {alias}')
            for atoms in alternatives:
                group = tuple(_pattern(atom) for atom in atoms)
                if (len(group) == 1 and group[0][0] == 'meta_pattern'
                        and row.get('origin') != 'wappalyzer-local'):
                    self.generator_names.add(name.casefold())
                if row.get('origin') == 'rapid7-recog' and len(group) == 1 and group[0][0] in (
                        'header', 'header_pattern'):
                    self.recog_headers.add(group[0])
                    channel, key, template = group[0]
                    # Для однозначного Product/{version} общий разбор баннера
                    # не должен возвращать произвольный суффикс как версию.
                    prefix, slot, suffix = template.removeprefix('(?i)').partition('{version}')
                    if channel == 'header_pattern' and slot and not suffix and prefix == name + '/':
                        self.recog_version_prefixes[key].add(prefix.casefold())
                for channel, key, value in group:
                    if channel == 'server_component' and (key != 'Apache' or not re.fullmatch(_COMPONENT_NAME, value)):
                        raise ValueError('Invalid fingerprint server component')
                    if channel == 'relative_script' and (key != 'suffix' or not _RELATIVE_SCRIPT.fullmatch(value)
                                                         or value.count('/') != 1):
                        raise ValueError('Invalid fingerprint relative script suffix')
                    if channel == 'script_host' and (value != 'declared' or not _SCRIPT_HOST.fullmatch(key)):
                        raise ValueError('Invalid fingerprint script host')
                    if channel == 'title':
                        if key != 'document':
                            raise ValueError('Invalid fingerprint title selector')
                        self.titles.add(value)
                    if channel in _VALUE_PATTERNS:
                        prefix, regex = value_pattern(channel, key, value)
                        entry = (channel, key, value), regex
                        bucket = self.value_patterns[_VALUE_PATTERNS[channel], key, prefix]
                        if entry not in bucket:
                            bucket.append(entry)
                        channel = _VALUE_PATTERNS[channel]
                    self.keys[channel].add(key)
                    if channel in _DYNAMIC:
                        self.body_literals[channel].add((key, value))
                    if channel in _REMOTE and '{' in value:
                        parts = value.split('/')
                        slots = [part for part in parts if '{' in part or '}' in part]
                        if (not value.startswith('/') or len(slots) != 1
                                or (slots[0] != '{id}' and not _PATH_VERSION_SLOT.fullmatch(slots[0]))):
                            raise ValueError(f'Invalid fingerprint URL template: {name}')
                        self.paths[channel, key].add(tuple(parts))
                self.index[group[0]].append((name, group))
            for field in ('requires', 'excludes', 'implies'):
                values = row.get(field, [])
                if not isinstance(values, list) or not all(_string(p) for p in values):
                    raise ValueError(f'Invalid fingerprint relationship: {name}')
            version = row.get('version')
            if version is not None and (not _string(version, 80) or not _VERSION.fullmatch(version)):
                raise ValueError(f'Invalid fingerprint version: {name}')
        if sum(map(len, self.body_literals.values())) > 128:
            raise ValueError('Too many bounded content literals')
        graph = {}
        for name, row in self.products.items():
            dependencies = set(row.get('requires', [])) | set(row.get('excludes', []))
            implied = row.get('implies', [])
            if not (dependencies | set(implied)) <= self.products.keys():
                raise ValueError(f'Unknown fingerprint relationship: {name}')
            if any(target == name or self.products[target].get('kind') not in ('protocol', 'format')
                   for target in implied):
                raise ValueError(f'Unsafe implication: {name}')
            graph[name] = dependencies
        while graph:
            ready = [name for name, deps in graph.items() if not deps]
            if not ready:
                raise ValueError('Cyclic fingerprint requirements or exclusions')
            self.order.extend(ready)
            for name in ready:
                del graph[name]
            for deps in graph.values():
                deps.difference_update(ready)
        self.rank = {name: index for index, name in enumerate(self.order)}
        for row in packages:
            self._package(row)

    def _package(self, row):
        if not isinstance(row, dict):
            raise ValueError('Invalid fingerprint package')
        name, version = row.get('name'), row.get('version')
        if (not _string(name) or not _string(version, 80) or not _VERSION.fullmatch(version)
                or not _source(row.get('source')) or not _string(row.get('license'))
                or row.get('origin') not in ('npm', 'debian')):
            raise ValueError('Invalid fingerprint package')
        files = row.get('files')
        if not isinstance(files, list) or not files or len(files) > 128:
            raise ValueError('Invalid fingerprint package files')
        for entry in files:
            if not isinstance(entry, list) or len(entry) != 2:
                raise ValueError('Invalid fingerprint package file')
            path, digest = entry
            if (not _string(path, 240) or not path.endswith((*_JS_SUFFIXES, '.css'))
                    or path.startswith('/') or '\\' in path or '..' in path.split('/')
                    or not isinstance(digest, str) or not _HASH.fullmatch(digest)):
                raise ValueError('Invalid fingerprint package file')
            media = 'css' if path.endswith('.css') else 'js'
            value = name, version, row['origin'], row['source'], media
            if self.digests.setdefault(digest, value) != value:
                raise ValueError('Ambiguous fingerprint digest')

    def url_facts(self, channel, value, facts, versions):
        if not value or len(value) > 2048 or any(ord(c) <= 32 or c == '\\' for c in value):
            return
        if channel == 'script_end' and ('?' in value or '#' in value):
            return
        try:
            url = urlsplit(value)
            scheme = url.scheme or 'https'
            if (scheme not in ('http', 'https') or url.username is not None
                    or url.hostname not in self.keys.get(channel, ())
                    or url.port not in (None, 443 if scheme == 'https' else 80)):
                return
        except ValueError:
            return
        if channel == 'script_host':
            if url.path.strip('/'):
                facts.add((channel, url.hostname, 'declared'))
            return
        if '{' not in url.path and '}' not in url.path:
            facts.add((channel, url.hostname, url.path))
        parts = url.path.split('/')
        for template in self.paths.get((channel, url.hostname), ()):
            if len(parts) != len(template):
                continue
            version = None
            for actual, expected in zip(parts, template):
                if expected == '{id}' and _PATH_ID.fullmatch(actual):
                    continue
                if expected.endswith('{version}'):
                    prefix = expected.removesuffix('{version}')
                    candidate = actual.removeprefix(prefix)
                    if actual.startswith(prefix) and len(candidate) <= 80 and _VERSION.fullmatch(candidate):
                        version = candidate
                        continue
                if actual != expected or '{' in expected:
                    break
            else:
                fact = (channel, url.hostname, '/'.join(template))
                facts.add(fact)
                if version:
                    versions[fact].add(version)

    def _value_matches(self, channel, key, value):
        if 3 <= len(value) <= 256 and value.isascii():
            for atom, regex in self.value_patterns.get((channel, key, value[:3].lower()), ()):
                match = regex.fullmatch(value)
                if match is not None:
                    yield atom, match.groupdict().get('version')

    def replaces_recog_banner(self, artifact, key, value):
        if (not self.recog_headers or not artifact.complete
                or not (_successful(artifact) or artifact.status == 101)):
            return False
        value = value.strip()
        brand, separator, _ = value.partition('/')
        return (('header', key, value) in self.recog_headers
                or (bool(separator) and brand.casefold() + '/' in self.recog_version_prefixes.get(key, ()))
                or any(atom in self.recog_headers for atom, _ in self._value_matches('header', key, value)))

    def replaces_generator(self, artifact, name):
        return _successful(artifact) and name.casefold() in self.generator_names

    def match(self, facts, versions, inline_groups, element_groups=(), *, har_cookie_names=()):
        if self.value_patterns:
            derived = defaultdict(set)
            for channel, key, value in facts:
                if channel not in ('header', 'meta'):
                    continue
                for atom, version in self._value_matches(channel, key, value):
                    found = derived[atom]
                    if version:
                        found.add(version)
            if derived:
                facts = facts | derived.keys()
                versions = {**versions, **derived}
        matches = {}
        for atom in facts:
            for name, group in self.index.get(atom, ()):
                inline = {item for item in group if item[0] == 'inline'}
                element = {item for item in group if item[0] in _ELEMENT}
                if (all(item in facts for item in group)
                        and (not inline or any(inline <= seen for seen in inline_groups))
                        and (len(element) < 2 or not any(item[0] == 'dom' for item in element)
                             or any(element <= seen for seen in element_groups))):
                    matches.setdefault(name, []).append(group)
        if not matches:
            return
        confirmed = {}
        for name in sorted(matches, key=self.rank.__getitem__):
            row = self.products[name]
            if (confirmed.keys() >= set(row.get('requires', []))
                    and not confirmed.keys() & set(row.get('excludes', []))):
                confirmed[name] = row
        for name, row in confirmed.items():
            label = _CATALOG_LABELS.get(row.get('origin'), 'Catalog signature: ')
            for group in sorted(matches[name]):
                details = []
                for channel, key, value in group[:5]:
                    detail = [f'{_VALUE_PATTERNS.get(channel, channel)} {key}']
                    if channel == 'cookie' and value in har_cookie_names:
                        detail = ['HAR response.cookies name']
                    if channel in _REMOTE and channel != 'script_host':
                        detail.append(value)
                    elif channel in _DETAILED_CHANNELS:
                        detail.append(' ' + value)
                    details.append(''.join(detail)[:110])
                if len(group) > 5:
                    details.append(f'{len(group) - 5} additional predicates')
                detail = ' + '.join(details)
                observed = {version for atom in group for version in versions.get(atom, ())}
                for version in sorted(observed) or [row.get('version')]:
                    yield (name, version, row.get('confidence', 'likely'),
                           label + detail, row['category'])
        implied = set(confirmed)
        for name, row in confirmed.items():
            for target in row.get('implies', []):
                if target not in implied:
                    implied.add(target)
                    yield (target, None, 'unsure', 'Catalog implication: ' + name,
                           self.products[target]['category'])


def _read_catalog(path, key):
    if path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError('Fingerprint catalog exceeds limit')
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or data.get('schema') != 1 or not isinstance(data.get(key), list):
        raise ValueError(f'Invalid fingerprint catalog: {path.name}')
    return data[key]


@lru_cache(maxsize=2)
def _load(root, extra=None):
    items = []
    for filename, key in [('fingerprints.json', 'products'),
                          ('fingerprints_recog.json', 'products'),
                          ('fingerprints_recog_components.json', 'products'),
                          ('fingerprint_packages.json', 'packages')]:
        path = root / filename
        if not path.is_file():
            items.append([])
            continue
        items.append(_read_catalog(path, key))
    native, recog, components, packages = items
    local = _read_catalog(extra, 'products') if extra is not None else []
    return FingerprintCatalog(native + recog + components + local, packages)


def default_catalog():
    extra = os.environ.get('TECH_STACK_DISCOVERY_EXTRA_FINGERPRINTS')
    return _load(config_dir(), Path(extra).expanduser().resolve() if extra else None)


def _mime(artifact):
    return artifact.mime.partition(';')[0].strip().lower()


def _json_structure(text):
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def _selected_fields(document, keys):
    for key in keys:
        value = document
        for field in key.split('.'):
            value = value.get(field) if isinstance(value, dict) else None
        if isinstance(value, str):
            yield key, value
        elif type(value) in (int, bool):
            yield key, json.dumps(value)


def _apache_components(values):
    for value in values[:16]:
        if len(value) > 1024 or not _APACHE_SERVER.fullmatch(value.strip()):
            continue
        for item in _SERVER_ITEM.finditer(value):
            token = item[0]
            if token.startswith('('):
                continue
            name, _, version = token.partition('/')
            if name != 'Apache':
                yield name, version if re.fullmatch(_BANNER_VERSION, version) else None


def _relative_script_suffix(value):
    if not value or len(value) > 2048:
        return None
    path = value.split('#', 1)[0].split('?', 1)[0]
    match = _RELATIVE_SCRIPT.fullmatch(path.removeprefix('/')) if not path.startswith('//') else None
    return match[1] if match else None


class CatalogAnalyzer(BaseAnalyzer):
    def __init__(self, catalog=None):
        self.catalog = catalog if catalog is not None else default_catalog()

    def supports(self, artifact):
        if self._har_cookie_names(artifact):
            return True
        mime = _mime(artifact)
        path = urlsplit(artifact.url).path
        kind = _asset_kind(artifact, mime, path)
        return artifact.complete and (
            bool(self.catalog.keys) and artifact.role == 'primary'
            or _successful(artifact)
            and (bool(self.catalog.digests) and kind in ('js', 'css')
                 or 'module' in self.catalog.keys and kind == 'js')
        )

    def analyze_linked(self, artifact, emit):
        self._digest(artifact, emit)
        if ('module' not in self.catalog.keys or not _successful(artifact)
                or _asset_kind(artifact, _mime(artifact), urlsplit(artifact.url).path) != 'js'):
            return
        with artifact.path.open('rb') as stream:
            body = stream.read(_MAX_BODY + 1)
        facts = set()
        versions = defaultdict(set)
        self._script(body.decode('utf-8-sig', errors='replace'), facts, versions)
        for row in self.catalog.match(facts, versions, ()):
            emit(*row)

    def _digest(self, artifact, emit):
        if not self.catalog.digests or not _successful(artifact):
            return
        kind = _asset_kind(artifact, _mime(artifact), urlsplit(artifact.url).path)
        if kind not in ('js', 'css'):
            return
        digest = getattr(artifact, 'content_digest', None)
        if digest is None:
            if artifact.path.stat().st_size > _MAX_FILE:
                return
            digest = sha256(artifact.path.read_bytes()).hexdigest()
        match = self.catalog.digests.get(digest)
        if match is None or kind != match[-1]:
            return
        name, version, origin, _source_url, _kind = match
        feed = 'npm release' if origin == 'npm' else 'distribution package'
        emit(name, version, 'certain', f'Package artifact digest: SHA-256 of a known {feed} file',
             _PACKAGE_CATEGORIES.get(name, 'library'))

    def _script(self, body, facts, versions, *, inline=False, module=True):
        for kind, value in observe_script(body, inline=inline, module=module,
                                          module_hosts=self.catalog.keys.get('module', ())):
            if kind == 'script_feature':
                facts.add((kind, value, 'observed'))
            else:
                self.catalog.url_facts(kind, value, facts, versions)

    def _markup(self, text, facts, versions, inline_groups, element_groups):
        keys = self.catalog.keys
        dom_keys = keys.get('dom', ())

        def tag_observation(tag, attrs):
            # Собираем связанные признаки отдельно для тега с нужным атрибутом.
            observed = set()
            for field in attrs:
                selector = f'{tag}.{field}'
                if selector in dom_keys:
                    observed.add(('dom', selector, attrs[field]))
            target = observed if observed else facts
            name = (attrs.get('name') or attrs.get('property') or '').lower()
            if tag == 'meta' and name in keys.get('meta', ()):
                facts.add(('meta', name, attrs.get('content', '')))
            value = attrs.get('src') if tag in ('script', 'img', 'iframe') else attrs.get('href') if tag == 'link' else None
            channel = 'script' if tag == 'script' else 'resource'
            if tag == 'script' and 'relative_script' in keys:
                suffix = _relative_script_suffix(value)
                if suffix is not None:
                    facts.add(('relative_script', 'suffix', suffix))
            if channel in keys:
                self.catalog.url_facts(channel, value, target, versions)
            if tag == 'script':
                for script_channel in ('script_end', 'script_host'):
                    if script_channel in keys:
                        self.catalog.url_facts(script_channel, value, target, versions)
            if tag == 'iframe' and 'embed' in keys and 'srcdoc' not in attrs:
                self.catalog.url_facts('embed', attrs.get('src'), target, versions)
            if tag == 'link' and 'style' in keys and 'stylesheet' in attrs.get('rel', '').lower().split():
                self.catalog.url_facts('style', attrs.get('href'), target, versions)
            if observed:
                facts.update(observed)
                element_groups.append(observed)

        def script_observation(body, module):
            observed = set()
            for key, literal in self.catalog.body_literals.get('inline', ()):
                if literal in body:
                    observed.add(('inline', key, literal))
            if observed:
                inline_groups.append(observed)
                facts.update(observed)
            if {'module', 'loader', 'script_feature'} & keys.keys():
                self._script(body, facts, versions, inline=True, module=module)

        def title_observation(title):
            if title in self.catalog.titles:
                facts.add(('title', 'document', title))

        parser = _MarkupParser(tag_observation=tag_observation, script_observation=script_observation,
                               title_observation=title_observation if self.catalog.titles else None)
        try:
            parser.feed(text)
            parser.close()
        except (AssertionError, ValueError):
            pass

    def _facts(self, artifact):
        keys = self.catalog.keys
        url = urlsplit(artifact.url)
        mime = _mime(artifact)
        kind = _asset_kind(artifact, mime, url.path)
        facts = {('mime', 'type', mime), ('url', 'host', url.hostname),
                 ('url', 'path', url.path), ('url', 'filename', url.path.rsplit('/', 1)[-1])}
        versions = defaultdict(set)
        inline_groups = []
        element_groups = []
        for key in keys.get('header', ()):
            facts.update(('header', key, value.strip()) for value in artifact.headers.get(key, ())[:16])
        if 'server_component' in keys:
            for name, version in _apache_components(artifact.headers.get('server', ())):
                fact = ('server_component', 'Apache', name)
                facts.add(fact)
                if version:
                    versions[fact].add(version)
        if 'cookie' in keys:
            names = artifact.security.get('cookies', {}).get('names', ())
            facts.update(('cookie', 'name', value) for value in names)
        structured = (_STRUCTURED & keys.keys()
                      if mime.endswith(('json', 'xml')) or url.path.endswith('.map') else set())
        parse_html = kind == 'html' and bool(_MARKUP & keys.keys())
        parse_module = kind == 'js' and 'module' in keys
        literals = self.catalog.body_literals.get(kind, ())
        if not (structured or parse_html or parse_module or literals):
            return facts, versions, inline_groups, element_groups
        with artifact.path.open('rb') as stream:
            raw = stream.read(_MAX_BODY + 1)
        text = raw[:_MAX_BODY].decode('utf-8-sig', errors='replace')
        for key, literal in literals:
            if literal in text:
                facts.add((kind, key, literal))
        if parse_html:
            markup = text.lower()
            if (('meta' in keys and '<meta' in markup) or '<script' in markup
                    or any(f'<{selector.partition(".")[0]}' in markup for selector in keys.get('dom', ()))
                    or ('title' in keys and '<title' in markup)
                    or ('embed' in keys and '<iframe' in markup)
                    or ('style' in keys and '<link' in markup)
                    or ('resource' in keys and any(tag in markup for tag in ('<link', '<img', '<iframe')))):
                self._markup(text, facts, versions, inline_groups, element_groups)
        if parse_module:
            self._script(text, facts, versions)
        if structured and len(raw) <= _MAX_BODY:
            self._structured(facts, mime, url.path, text, artifact.source)
        return facts, versions, inline_groups, element_groups

    def _structured(self, facts, mime, path, text, source):
        keys = self.catalog.keys
        if mime.endswith('xml'):
            if 'xml' in keys and '<!DOCTYPE' not in text:
                try:
                    node = ElementTree.fromstring(text)
                except (ValueError, ElementTree.ParseError):
                    return
                facts.add(('xml', 'root', node.tag))
                facts.update(('xml', key, value) for key, value in node.attrib.items() if key in keys['xml'])
            return
        if mime == 'application/vnd.techstack.tls+json':
            if source != 'tls':
                return
            channel = 'tls'
        elif mime == 'application/vnd.techstack.websocket+json':
            if source != 'websocket-handshake':
                return
            channel = 'websocket'
        elif path.endswith('.map'):
            channel = 'source_map'
        elif path.rsplit('/', 1)[-1] in ('package.json', 'package-lock.json', 'composer.json', 'composer.lock'):
            channel = 'package'
        else:
            channel = 'json'
        if channel in keys:
            facts.update((channel, key, value) for key, value in
                         _selected_fields(_json_structure(text), keys[channel]))

    def analyze(self, artifact, emit):
        self._digest(artifact, emit)
        if artifact.role != 'primary' or not self.catalog.keys:
            return
        har_names = self._har_cookie_names(artifact)
        if _successful(artifact) or artifact.status == 101:
            facts, versions, inline_groups, element_groups = self._facts(artifact)
        elif har_names:
            facts, versions, inline_groups, element_groups = set(), {}, (), ()
        else:
            return
        facts.update(('cookie', 'name', name) for name in har_names)
        for row in self.catalog.match(facts, versions, inline_groups, element_groups, har_cookie_names=har_names):
            emit(*row)

    def _har_cookie_names(self, artifact):
        names = getattr(artifact, 'har_cookie_names', ())
        if (names and 'cookie' in self.catalog.keys and artifact.source == 'har' and artifact.role == 'primary'
                and 200 <= artifact.status < 300 and artifact.status != 206):
            captured_headers = artifact.security.get('cookies', {}).get('names', ()) if artifact.complete else ()
            return set(names).difference(captured_headers)
        return ()


def _successful(artifact):
    return artifact.complete and 200 <= artifact.status < 300 and artifact.status != 206
