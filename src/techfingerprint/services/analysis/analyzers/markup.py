"""Распознавание технологий по сохранённой разметке и баннерам ресурсов."""
from collections import Counter, defaultdict
from html import unescape
from html.parser import HTMLParser
import json
import re
from urllib.parse import parse_qs, urlsplit

from techfingerprint.services.analysis.analyzers.base import BaseAnalyzer
from techfingerprint.services.analysis.analyzers.catalog_script import backbone_release
from techfingerprint.services.analysis.analyzers.markup_signatures import (
    BANNER_SIGNATURES,
    SCRIPT_SIGNATURES,
    SEMVER,
)


_JS_MIME = frozenset({
    'application/ecmascript', 'application/javascript', 'application/x-ecmascript',
    'application/x-javascript', 'text/ecmascript', 'text/javascript',
    'text/javascript1.0', 'text/javascript1.1', 'text/javascript1.2',
    'text/javascript1.3', 'text/javascript1.4', 'text/javascript1.5',
    'text/jscript', 'text/livescript', 'text/x-ecmascript', 'text/x-javascript',
})
_HTML_MIME = frozenset({'text/html', 'application/xhtml+xml'})
_SCRIPT_TYPES = _JS_MIME | {'', 'module'}
_VOID_TAGS = frozenset({
    'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta',
    'param', 'source', 'track', 'wbr',
})
_RAW_TEXT = ('iframe', 'noembed', 'noscript', 'plaintext', 'textarea', 'title', 'xmp')
_INERT_TAGS = frozenset(_RAW_TEXT + ('code', 'pre', 'template', 'style'))
_ALPINE_DIRECTIVES = ('x-init', 'x-show', 'x-text', 'x-effect', 'x-model')
_HTMX_METHODS = ('hx-get', 'hx-post', 'hx-put', 'hx-patch', 'hx-delete')
_HTMX_OPTIONS = ('hx-target', 'hx-swap', 'hx-trigger', 'hx-include', 'hx-indicator', 'hx-vals', 'hx-select')
_ACTION = re.compile(r'(?:[^\s]+->)?(?P<controller>[\w-]+)#[A-Za-z_$][\w$]*(?::[^\s]+)*')
_ANGULAR_HOST = re.compile(r'_nghost-[a-z0-9_-]+')
_ANGULAR_VERSION = re.compile(SEMVER)
_MARKUP_VERSION_PLACEHOLDER = '0.0.0-PLACEHOLDER'
_CHARSET = re.compile(r'@charset\s+"[^"\r\n]+"\s*;', re.I)
_LEADING_COMMENT = re.compile(r'\s*/\*(?P<body>.*?)\*/', re.S)
_HTML_BYTE_LIMIT = 2 * 1024 * 1024
_BANNER_BYTE_LIMIT = 8 * 1024
# В читаемом дистрибутиве D3 3.x объявление версии и инициализация
# d3_arraySlice стоят непосредственно в начале обёртки выпуска.
# BSD-3-Clause · https://github.com/d3/d3/blob/v3.5.16/d3.js
_D3_RELEASE = re.compile(
    r"""[\ufeff\s]*!\s*function\s*\(\s*\)\s*\{\s*var\s+d3\s*=\s*\{\s*version\s*:\s*"""
    r"""(?P<quote>["'])(?P<version>3\.[0-9]{1,3}\.[0-9]{1,3})(?P=quote)\s*}\s*;\s*"""
    r"""(?://[ \t]*semver[ \t]*\r?\n\s*)?var\s+d3_arraySlice\s*=\s*\[\s*\]\s*\.\s*slice\b"""
)


def _artifact_kind(artifact):
    if not artifact.complete:
        return None
    mime = artifact.mime.partition(';')[0].strip().lower()
    if mime in _HTML_MIME and artifact.role == 'primary':
        return 'html'
    if mime == 'text/css':
        return 'css'
    if mime in _JS_MIME:
        return 'js'
    if artifact.source == 'source-map-embedded':
        if mime == 'application/vnd.techstack.source+css':
            return 'css'
        if mime in ('application/vnd.techstack.source+js', 'application/vnd.techstack.source+mjs',
                    'application/vnd.techstack.source+cjs'):
            return 'js'
    return None


def _script_signature(raw_url):
    url = raw_url.strip()
    if any(ord(char) <= 32 or char == '\\' for char in url):
        return None
    try:
        parts = urlsplit(url)
        scheme = parts.scheme or 'https'
        if scheme not in ('https', 'http') or parts.username is not None:
            return None
        if parts.port not in (None, 443 if scheme == 'https' else 80):
            return None
    except ValueError:
        return None

    for signature in SCRIPT_SIGNATURES:
        if parts.hostname not in signature.hosts:
            continue
        match = re.fullmatch(signature.path, parts.path)
        if not match:
            continue
        if signature.query:
            key, value_pattern = signature.query
            try:
                values = parse_qs(parts.query, keep_blank_values=True, max_num_fields=64).get(key, [])
            except ValueError:
                return None
            if len(values) != 1 or not re.fullmatch(value_pattern, values[0]):
                continue
        return signature, match.groupdict().get('version')
    return None


def _banner_matches(text, kind):
    # Только последовательность комментариев в начале ресурса. CSS может
    # начинаться с объявления кодировки перед лицензионным комментарием.
    prefix = text.lstrip('\ufeff\t\r\n ')
    if kind == 'css':
        charset = _CHARSET.match(prefix)
        if charset:
            prefix = prefix[charset.end():]
    offset = 0
    while comment := _LEADING_COMMENT.match(prefix, offset):
        body = comment['body'].removeprefix('!')
        lines = '\n'.join(line.strip().removeprefix('*').strip() for line in body.splitlines()).strip()
        for signature in BANNER_SIGNATURES:
            if kind not in signature.kinds:
                continue
            match = signature.lines.match(lines)
            if match and (match.end() == len(lines) or lines[match.end()] == '\n'):
                yield signature.name, match['version'], signature.category
        offset = comment.end()


def _livewire_snapshot(value):
    try:
        snapshot = json.loads(value)
    except (ValueError, RecursionError):
        return False
    return isinstance(snapshot, dict) and {'state', 'memo'} <= snapshot.keys()


class _MarkupParser(HTMLParser):
    CDATA_CONTENT_ELEMENTS = HTMLParser.CDATA_CONTENT_ELEMENTS + _RAW_TEXT

    def __init__(self, *, tag_observation=None, script_observation=None, title_observation=None):
        self._tag_observation = tag_observation
        self._script_observation = script_observation
        self._title_observation = title_observation
        self._title_text = None
        self._inline_script = False
        self._module_script = False
        super().__init__(convert_charrefs=True)
        self.findings = {}
        self._inert = []
        self._scopes = []
        self._open = defaultdict(list)
        self._alpine_depth = 0
        self._controllers = Counter()

    def _record(self, name, detail, category='framework', version=None):
        self.findings[name, version, f'HTML directive signature: {detail}', category] = None

    def _dom_signatures(self, tag, attrs, alpine, controllers):
        # MIT · https://alpinejs.dev/directives/data · https://alpinejs.dev/directives/init
        if (alpine or self._alpine_depth) and any(attrs.get(directive) for directive in _ALPINE_DIRECTIVES):
            self._record('Alpine.js', 'x-data scope paired with an Alpine directive')

        # 0BSD · https://htmx.org/attributes/hx-target/ · https://github.com/bigskysoftware/htmx/blob/master/LICENSE
        def htmx_attribute(name):
            return attrs.get(name) or attrs.get(f'data-{name}')

        if any(htmx_attribute(name) for name in _HTMX_METHODS) and any(htmx_attribute(name) for name in _HTMX_OPTIONS):
            self._record('htmx', 'HTTP verb and companion hx-* attributes on the same element', 'library')

        # MIT · https://stimulus.hotwired.dev/reference/actions
        for action in attrs.get('data-action', '').split():
            match = _ACTION.fullmatch(action)
            if match and (match['controller'] in controllers or self._controllers[match['controller']]):
                self._record('Stimulus', 'data-action descriptor matches an enclosing data-controller')
                break

        # MIT · https://livewire.laravel.com/docs/3.x/hydration
        # Livewire связан с Laravel, а точная версия из snapshot недоступна.
        if attrs.get('wire:id') and attrs.get('wire:snapshot') and _livewire_snapshot(attrs['wire:snapshot']):
            self._record('Livewire', 'wire:id paired with a Livewire hydration snapshot')

        # MIT · https://turbo.hotwired.dev/handbook/frames
        if tag == 'turbo-frame' and attrs.get('id') and attrs.get('src'):
            self._record('Hotwire Turbo', 'turbo-frame element with id and src')

        # MIT · https://github.com/angular/angular/blob/main/packages/core/src/render3/component_ref.ts
        # https://github.com/angular/angular/blob/main/packages/platform-browser/src/dom/dom_renderer.ts
        version = attrs.get('ng-version', '')
        if _ANGULAR_VERSION.fullmatch(version) and version != _MARKUP_VERSION_PLACEHOLDER:
            if any(_ANGULAR_HOST.fullmatch(name) for name in attrs):
                self._record('Angular', 'ng-version and generated _nghost-* on the same element', version=version)

    @staticmethod
    def _attributes(attrs):
        # HTML сохраняет первое значение повторяющегося атрибута.
        attributes = {}
        for name, value in attrs:
            attributes.setdefault(name, (value or '').strip())
        return attributes

    def handle_starttag(self, tag, attrs):
        if tag == 'title' and self._title_observation and not self._inert and not self._foreign_markup():
            self._title_text = ''
        if tag in _INERT_TAGS:
            # src относится к самому iframe, его содержимое остаётся инертным.
            if tag == 'iframe' and self._tag_observation and not self._inert and not self._foreign_markup():
                self._tag_observation(tag, self._attributes(attrs))
            self._inert.append(tag)
        if self._inert:
            return

        attributes = self._attributes(attrs)
        script_type = attributes.get('type', '').lower()
        if tag == 'script':
            self._inline_script = script_type in _SCRIPT_TYPES and not attributes.get('src')
            self._module_script = script_type == 'module'
        if (self._tag_observation and not self._foreign_markup()
                and (tag != 'script' or script_type in _SCRIPT_TYPES)):
            self._tag_observation(tag, attributes)
        if tag == 'script' and script_type in _SCRIPT_TYPES and attributes.get('src'):
            result = _script_signature(attributes['src'])
            if result:
                signature, version = result
                reason = f'Official script reference: {signature.name} in an executable script element'
                self.findings[signature.name, version, reason, signature.category] = None
            return
        if tag in ('script', 'base', 'head', 'link', 'meta'):
            return

        alpine = 'x-data' in attributes
        controllers = tuple(attributes.get('data-controller', '').split())
        self._dom_signatures(tag, attributes, alpine, controllers)
        if tag not in _VOID_TAGS:
            self._open[tag].append(len(self._scopes))
            self._scopes.append((tag, alpine, controllers))
            self._alpine_depth += alpine
            self._controllers.update(controllers)

    def handle_data(self, data):
        if self._title_text is not None:
            self._title_text += data
        if self._script_observation and self._inline_script and not self._inert and not self._foreign_markup():
            self._script_observation(data, self._module_script)

    def _foreign_markup(self):
        return self._open.get('svg') or self._open.get('math')

    def handle_endtag(self, tag):
        if tag == 'title' and self._title_text is not None:
            self._title_observation(unescape(self._title_text).strip())
            self._title_observation = None
            self._title_text = None
        if tag == 'script':
            self._inline_script = False
        if self._inert:
            if tag == self._inert[-1]:
                self._inert.pop()
            return
        if not self._open.get(tag):
            return
        position = self._open[tag][-1]
        while len(self._scopes) > position:
            node, alpine, controllers = self._scopes.pop()
            self._open[node].pop()
            self._alpine_depth -= alpine
            for controller in controllers:
                self._controllers[controller] -= 1
                if not self._controllers[controller]:
                    del self._controllers[controller]


class MarkupAnalyzer(BaseAnalyzer):
    """Анализирует содержимое артефактов и не выполняет внешних запросов."""

    def supports(self, artifact):
        return _artifact_kind(artifact) is not None

    def analyze(self, artifact, emit):
        kind = _artifact_kind(artifact)
        if not kind:
            return
        limit = _HTML_BYTE_LIMIT if kind == 'html' else _BANNER_BYTE_LIMIT
        with artifact.path.open('rb') as stream:
            text = stream.read(limit).decode('utf-8', errors='replace')
        if kind == 'html':
            parser = _MarkupParser()
            try:
                parser.feed(text)
                parser.close()
            except (AssertionError, ValueError):
                # HTMLParser может отклонить нестандартные секции и числовые ссылки.
                pass
            for name, version, reason, category in parser.findings:
                emit(name, version, 'likely', reason, category)
        else:
            for name, version, category in dict.fromkeys(_banner_matches(text, kind)):
                emit(name, version, 'likely', f'Local asset banner: {name} release version in a leading {kind.upper()} comment', category)
            if kind == 'js' and (release := _D3_RELEASE.match(text[:1024])):
                emit('D3.js', release['version'], 'likely',
                     'Local asset code: D3 release wrapper and version declaration', 'library')
            if kind == 'js' and (version := backbone_release(text)):
                emit('Backbone.js', version, 'likely',
                     'Local asset code: Backbone AMD wrapper and release object', 'library')
