"""Static reference extraction. No code execution or arbitrary API invocation."""
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from techfingerprint.shared.urls import is_dependency_content, normalize_url

class HTMLReferences(HTMLParser):

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.refs = []
        self.base = None
        self.scripts = []
        self.in_script = False
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'base' and (not self.base):
            self.base = a.get('href')
        if tag == 'script':
            self.in_script = not a.get('src')
        if tag == 'script' and a.get('src'):
            self.refs.append((a['src'], 'script', True))
        elif tag == 'link' and a.get('href'):
            rel = set((a.get('rel') or '').lower().split())
            if rel & {'next', 'prev', 'previous'}:
                self.refs.append((a['href'], 'navigation', True))
            else:
                self.refs.append((a['href'], 'link', bool(rel & {'stylesheet', 'modulepreload', 'manifest', 'icon'} or ('preload' in rel and a.get('as') in {'script', 'style', 'font', 'image'}))))
        elif tag in ('a', 'area', 'iframe', 'img', 'source', 'form'):
            value = a.get('href') or a.get('src') or a.get('action')
            if value:
                self.refs.append((value, tag, tag in ('a', 'area', 'iframe', 'img', 'source')))
        if tag == 'meta':
            content = a.get('content') or ''
            if content.startswith(('https://', 'http://')):
                self.refs.append((content, 'meta', False))
            elif (a.get('http-equiv') or '').strip().lower() == 'refresh':
                # A meta-refresh (including the no-JS fallback of challenge
                # pages) is an ordinary browser navigation target.
                m = re.search(r'url\s*=\s*[\'"]?([^\'";]+)', content, re.I)
                if m and m[1].strip():
                    self.refs.append((m[1].strip(), 'navigation', True))
        if tag == 'form':
            self._form = {'method': (a.get('method') or 'get').lower(), 'action': a.get('action') or '', 'fields': []}
        elif self._form is not None and tag in ('input', 'textarea', 'select', 'button'):
            self._form['fields'].append({'name': a.get('name') or '', 'type': (a.get('type') or tag).lower(), 'value': a.get('value')})

    def handle_endtag(self, tag):
        if tag == 'script':
            self.in_script = False
        if tag == 'form' and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def handle_data(self, data):
        if self.in_script:
            self.scripts.append(data)

FILE_SUFFIX = re.compile(r'\.(?:m?js|cjs|css|map|json|webmanifest|xml|svg|png|jpe?g|gif|webp|avif|ico|woff2?|ttf|otf|wasm|pdf|txt|mp4|webm|mp3|ogg)$', re.I)

def is_file_reference(url):
    return bool(FILE_SUFFIX.search(urlsplit(url).path))

# Consume complete quoted strings; never restart a match at a closing quote.
# This deliberately does not evaluate concatenations or JS expressions.
QUOTED = re.compile(r"""//[^\r\n]*|/\*.*?\*/|(['"])((?:\\.|(?!\1)[^\\\r\n])*)\1""", re.S)
STATIC = re.compile(r'\.(?:m?js|cjs|css|map|json|webmanifest|html?)(?:[?#]|$)', re.I)
RELATIVE_FILE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*\.(?:m?js|cjs|css|map|webmanifest|html?)(?:\?[^\s\"'<>]{1,512})?", re.I)
# A plausible application route: path segments of letters, digits and common
# punctuation. Wildcard patterns ("/*"), template strings ("/%id%/"), the bare
# root and every other shape are not navigable addresses.
ROUTE = re.compile(r'/[A-Za-z0-9_][A-Za-z0-9_\-./]{0,254}')
# An explicitly declared client-side route: router menu entries ("to":"/x",
# "path":"/x"), redirects and navigation calls (push("/x"), navigate('/x')).
# Matched directly in the source, independent of string-quote pairing in
# minified bundles.
ROUTE_DECL = re.compile(
    r"""(?:\b(?:to|path|redirect|alias)\s*:\s*|\b(?:push|replace|assign|navigate)\(\s*)(['"])(/[A-Za-z0-9_][A-Za-z0-9_\-./]{0,254})\1""")
# A bare name such as "gtm.js" may be an analytics event, not a file.
# Require a resource-loading context for bare relative filenames.
FILE_CONTEXT = re.compile(r'(?:(?:\b(?:import|require|Worker|SharedWorker|URL)\s*\(\s*)|(?:\b(?:import|from)\s+)|(?:\b(?:src|href)\s*[:=]\s*))$', re.I)
NAVIGATION_CONTEXT = re.compile(r'(?:(?:\b(?:window\.)?location(?:\.href)?\s*=\s*)|(?:\b(?:window\.)?location\.(?:assign|replace)\s*\(\s*))$')
ABSOLUTE_OR_ROOT = re.compile(r"""(?:(?:https?|wss?)://|//|/|\.{1,2}/)[^\s"'<>]{1,2048}""")
# Bare DNS names in explicit HOST/URL configuration fields are observations,
# not complete URLs: do not invent a scheme or perform a request.
HOST_FIELD = re.compile(r'''(?:["']?[A-Za-z_][A-Za-z0-9_]*(?:_HOST|_URL|_HOSTNAME)["']?)\s*:\s*$''', re.I)
DNS_NAME = re.compile(r'(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')
MAP = re.compile('[#@]\\s*sourceMappingURL\\s*=\\s*([^\\s*]+)')
CSS_URL = re.compile('url\\(\\s*["\']?([^\\s"\');]+)', re.I)
CSS = re.compile('@import\\s+(?:url\\(\\s*)?["\']?([^\\s"\');]+)', re.I)
LINK = re.compile('<([^>]+)>\\s*;\\s*rel\\s*=\\s*["\\\']?([^;,"\\\']+)', re.I)

class DiscoveryEngine:

    def extract(self, url, mime, body, headers, limit):
        refs = []
        base = url
        literal_body = body
        if 'html' in mime:
            p = HTMLReferences()
            p.feed(body)
            p.close()
            refs.extend(p.refs)
            literal_body = "\n".join(p.scripts)
            if p.base:
                try:
                    base = normalize_url(urljoin(url, p.base))
                except (ValueError, TypeError):
                    pass
        if any((x in mime for x in ('html', 'javascript', 'ecmascript', 'json', 'xml', 'text/'))) or STATIC.search(urlsplit(url).path):
            for match in QUOTED.finditer(literal_body):
                value = match.group(2)
                if value is None:
                    continue
                # A string used as one part of a computed URL is an observation,
                # not a complete address to request.
                dynamic = (literal_body[match.end():match.end()+32].lstrip().startswith('+')
                           or literal_body[max(0, match.start()-32):match.start()].rstrip().endswith('+'))
                prefix = literal_body[max(0, match.start()-128):match.start()]
                if ABSOLUTE_OR_ROOT.fullmatch(value):
                    navigation = ('javascript' in mime or 'ecmascript' in mime or 'html' in mime) and NAVIGATION_CONTEXT.search(prefix)
                    resource = not dynamic and FILE_CONTEXT.search(prefix) and STATIC.search(value)
                    # A fully qualified URL written literally in the source
                    # (SPA routes, API bases) is a complete address even
                    # without a resource context; relative strings stay
                    # observations because they may be computed-URL parts.
                    source_absolute = not dynamic and value.lower().startswith(('http://', 'https://'))
                    refs.append((value, 'navigation' if navigation else 'static-resource' if resource else 'literal',
                                 bool(navigation or STATIC.search(value) or source_absolute) and not dynamic))
                    # A root-relative extensionless path-shaped string in
                    # JavaScript is how SPA bundles declare their routes
                    # ("to":"/company"). The engine re-binds it to the scanned
                    # origin when the bundle is served from a dependency host;
                    # the fetch flag stays off — navigation comes from the
                    # re-binding.
                    if (('javascript' in mime or 'ecmascript' in mime) and not dynamic
                            and ROUTE.fullmatch(value)):
                        refs.append((value, 'route', False))
                elif not dynamic and HOST_FIELD.search(prefix) and DNS_NAME.fullmatch(value):
                    refs.append((value.lower(), 'hostname', False))
                elif ('javascript' in mime or 'ecmascript' in mime or 'html' in mime) and RELATIVE_FILE.fullmatch(value):
                    if FILE_CONTEXT.search(prefix):
                        refs.append((value, 'static-resource' if not dynamic else 'literal', not dynamic))
            # Explicitly declared client-side routes are matched directly in
            # the source: router menu entries ("to":"/company") and
            # navigation calls survive even where quote pairing in minified
            # code breaks the generic string scan.
            if 'javascript' in mime or 'ecmascript' in mime:
                refs.extend((m.group(2), 'route', False) for m in ROUTE_DECL.finditer(literal_body))
            refs.extend(((m, 'source-map', True) for m in MAP.findall(body) if not m.startswith('data:')))
        if 'css' in mime:
            refs.extend(((m, 'css-import', True) for m in CSS.findall(body)))
            refs.extend(((m, 'css-url', True) for m in CSS_URL.findall(body)))
        for name in ('sourcemap', 'x-sourcemap'):
            refs.extend(((v, 'source-map-header', True) for v in headers.get(name, [])))
        for value in headers.get('link', []):
            refs.extend(((u, 'header-link', r.strip() in ('stylesheet', 'modulepreload', 'manifest')) for u, r in LINK.findall(value)))
        seen = set()
        result = []
        for raw, kind, fetch in refs:
            try:
                target = raw if kind == 'hostname' else normalize_url(urljoin(base, raw))
            except (ValueError, TypeError):
                continue
            if (target, kind) in seen:
                continue
            seen.add((target, kind))
            result.append((target, kind, fetch))
            if len(result) > limit:
                break
        return (result[:limit], len(result) > limit)

    def forms(self, url: str, mime: str, body: str) -> list[dict]:
        """Resolve declared forms of an HTML body to absolute submission URLs."""
        if 'html' not in mime:
            return []
        p = HTMLReferences()
        try:
            p.feed(body)
            p.close()
        except Exception:
            return []
        resolved = []
        for form in p.forms:
            action = form.get('action') or url
            try:
                target = normalize_url(urljoin(url, action))
            except (ValueError, TypeError):
                continue
            fields = []
            for field in form['fields'][:64]:
                name = (field.get('name') or '').strip()
                if not name or len(name) > 256:
                    continue
                fields.append({'name': name, 'type': field.get('type') or 'text', 'value': field.get('value')})
            resolved.append({'url': target, 'method': form['method'] if form['method'] in ('get', 'post') else 'get', 'fields': fields})
        return resolved[:50]


_CSRF_META = re.compile(
    r'<meta\s+[^>]*?\bname\s*=\s*["\'](?P<name>[-_a-z0-9]*(?:csrf|xsrf|token)[-_a-z0-9]*)["\'][^>]*?\bcontent\s*=\s*["\'](?P<value>[^"\']{8,512})["\']',
    re.I)
_CSRF_META_REVERSED = re.compile(
    r'<meta\s+[^>]*?\bcontent\s*=\s*["\'](?P<value>[^"\']{8,512})["\'][^>]*?\bname\s*=\s*["\'](?P<name>[-_a-z0-9]*(?:csrf|xsrf|token)[-_a-z0-9]*)["\']',
    re.I)


def csrf_meta_tokens(body: str) -> dict[str, str]:
    """Collect CSRF-style meta tokens (name -> value) without executing code."""
    tokens: dict[str, str] = {}
    for pattern in (_CSRF_META, _CSRF_META_REVERSED):
        for m in pattern.finditer(body):
            name = m['name'].strip().lower()
            value = ' '.join(m['value'].split())
            if name and value:
                tokens.setdefault(name, value)
    return tokens


def is_dependency_reference(url, kind, fetch):
    """A declared static code/style/map dependency, not an arbitrary URL literal."""
    if not fetch or kind not in {'script', 'link', 'static-resource', 'source-map',
                                  'source-map-header', 'css-import', 'header-link'}:
        return False
    path = urlsplit(url).path.lower()
    # Script and CSS imports can have extensionless URLs. Other references
    # need a recognizable static suffix; never expand a page/HTML reference.
    if path.endswith(('.html', '.htm')):
        return False
    return kind in {'script', 'css-import', 'source-map', 'source-map-header'} or bool(
        re.search(r'\.(?:m?js|cjs|css|map|webmanifest|json)$', path))
