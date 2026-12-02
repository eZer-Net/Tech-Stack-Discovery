"""Content signatures: version-bearing libraries, framework markers, CMS."""
import re
from urllib.parse import urlsplit

from techfingerprint.services.analysis.analyzers.base import BaseAnalyzer, SEMVER, category

_LEGACY_BANNER_VERSION = rf"(?P<v>{SEMVER}|\d+\.\d+)"

# Version-bearing library signatures. A name may carry several patterns
# (banner form and URL-path form); the first match wins per artifact.
LIBRARIES = {
    'jQuery': ['\\bjQuery(?: JavaScript Library)?[ /-]*v?(?P<v>\\d+\\.\\d+(?:\\.\\d+)?)',
               'jquery[/@]v?(?P<v>\\d+\\.\\d+(?:\\.\\d+)?)'],
    'jQuery UI': rf'\bjQuery UI[ /-]*v?{_LEGACY_BANNER_VERSION}',
    'React': '\\bReact[ /-]*v?(?P<v>\\d+\\.\\d+(?:\\.\\d+)?)',
    'Vue.js': '\\bVue(?:\\.js)?[ /-]*v?(?P<v>\\d+\\.\\d+(?:\\.\\d+)?)',
    'Bootstrap': rf'\bBootstrap[ /-]*v?{_LEGACY_BANNER_VERSION}',
    'Lodash': '\\bLodash[ /-]*v?(?P<v>\\d+\\.\\d+(?:\\.\\d+)?)',
    'AngularJS': '\\bAngularJS[ /-]*v?(?P<v>\\d+\\.\\d+(?:\\.\\d+)?)',
    'core-js': 'core-js@[v]?(?P<v>\\d+\\.\\d+(?:\\.\\d+)?)',
    'Swiper': '\\bSwiper[ -]v?(?P<v>\\d+\\.\\d+(?:\\.\\d+)?)',
    'Spin.js': 'spin\\.js[/ @]v?(?P<v>\\d+\\.\\d+(?:\\.\\d+)?)',
}
MARKERS = {'Next.js': 'webpackChunk_N_E|__NEXT_DATA__', 'Nuxt': '__NUXT__', 'Vue.js': 'Vue\\.createApp', 'webpack': 'webpackChunk|webpackJsonp', 'Vite': '__vite__|/@vite/', 'Google Tag Manager': 'www\\.googletagmanager\\.com/(?:gtm\\.js|ns\\.html)',
           'Sentry': '@sentry/|__sentry_[a-z]|\\bSentry\\.init\\b|raven-js|Raven\\.config\\b',
           'Yandex.Metrika': 'mc\\.yandex\\.ru/metrika|yaCounter\\d+|ym\\(\\d{4,}',
           'VK Pixel': 'vk\\.com/js/api/openapi|vk\\.com/rtrg|\\bVK\\.Retargeting\\b',
           'Google Hosted Libraries': 'ajax\\.googleapis\\.com/ajax/libs/',
           'jsDelivr': 'cdn\\.jsdelivr\\.(?:com|net)',
           'Babel': '@babel/(?:runtime|polyfill|helpers|core)|babel-polyfill|babel-runtime',
           'Open Graph': '<meta[^>]+property=["\\\']og:',
           'Django': 'django\\.(?:catalog|pluralidx)|csrfmiddlewaretoken|__admin_media_prefix__',
           'Wagtail': '\\bwagtail\\b|wagtailimages/|data-wagtail|/admin/pages/\\d+/edit/',
           'core-js': '__core-js_shared__|core-js(?:@[0-9]|/(?:modules|library)|-browser)',
           'Swiper': '\\bswiper[-.][A-Za-z0-9_]+\\.js|\\bnew Swiper\\b|swiper-bundle',
           'Spin.js': '\\bspin\\.js\\b|\\bnew Spinner\\b',
           }
CMS = {'WordPress': '/wp-(?:content|includes)/', 'Drupal': '/core/(?:misc|modules)/|Drupal\\.settings', 'Joomla': '/media/system/js/|Joomla\\.getOptions', 'Wagtail': 'wagtailimages/|\\bwagtail\\b'}

# Evidence names that stay attributable to the main asset when they are found
# inside an explicitly linked static dependency (a bundle the page itself
# loads). Server-side markers (CMS, backend frameworks, cookies, headers) of
# a dependency origin are never attributed to the main asset.
CLIENT_EVIDENCE_NAMES = {'Next.js', 'Nuxt', 'Vue.js', 'webpack', 'Vite', 'Google Tag Manager',
                         'Sentry', 'core-js', 'Swiper', 'Spin.js', 'Babel',
                         'Google Hosted Libraries', 'jsDelivr', 'Yandex.Metrika', 'VK Pixel'}

# Indirect technology inference table: detecting the parent is static evidence
# for the runtime it is built on. The implied technology is emitted with
# reduced confidence ('unsure') and its own detection method, never as a
# directly observed fact. Consumed by ``techfingerprint.services.analysis.inference``.
IMPLICATIONS = {
    'Wagtail': ['Django'],
    'Django': ['Python'],
    'Flask': ['Python'],
    'FastAPI': ['Python'],
    'Laravel': ['PHP'],
    'WordPress': ['PHP'],
    'Drupal': ['PHP'],
    'Joomla': ['PHP'],
    'Ruby on Rails': ['Ruby'],
    'Spring': ['Java'],
    'Spring Boot': ['Java'],
    'ASP.NET': ['.NET'],
    'ASP.NET Core': ['.NET'],
    'Express': ['Node.js'],
    'NestJS': ['Node.js'],
    'Next.js': ['Node.js', 'React'],
    'Nuxt': ['Node.js', 'Vue.js'],
}


class StaticAnalyzer(BaseAnalyzer):

    def __init__(self, replaces_generator=None):
        self.replaces_generator = replaces_generator

    def analyze_linked(self, a, emit):
        def emit_client(name, version, confidence, source, category_name):
            if name in LIBRARIES or name in CLIENT_EVIDENCE_NAMES:
                emit(name, version, confidence, source, category_name)
        self.analyze(a, emit_client)

    def supports(self, a):
        # Any complete body with analyzable text: status codes no longer gate
        # analysis. A 404/403/500 page often carries the same client code,
        # generators and framework markers as a successful one.
        if a.complete and urlsplit(a.url).path.lower().endswith('.map'):
            # Source maps are JSON by construction, but static hosts often
            # label them ``binary/octet-stream``; the extension decides
            # (an HTML catch-all body is refused, as in discovery).
            return 'html' not in a.mime
        return a.complete and (a.mime.startswith('text/') or any((x in a.mime for x in ('javascript', 'ecmascript', 'json', 'xml', 'vnd.techstack.source+'))))

    def analyze(self, a, emit):
        text = a.text()
        for name, patterns in LIBRARIES.items():
            for pattern in ([patterns] if isinstance(patterns, str) else patterns):
                m = re.search(pattern, text, re.I)
                if m:
                    emit(name, m['v'], 'likely', 'Local version signature', category(name, 'library'))
                    break
        for name, pattern in MARKERS.items():
            if re.search(pattern, text):
                emit(name, None, 'likely', 'Local content signature', category(name))
        for name, pattern in CMS.items():
            if re.search(pattern, text, re.I):
                emit(name, None, 'likely', 'Characteristic CMS reference in content', 'cms')
        if 'html' in a.mime:
            # Every declared generator is technology evidence, not only CMS names.
            for m in re.finditer('<meta\\b[^>]*\\bname\\s*=\\s*["\\\']generator["\\\'][^>]*\\bcontent\\s*=\\s*["\\\']([^"\']+)', text, re.I):
                value = ' '.join(m[1].split())[:120]
                if value:
                    gm = re.match('^([A-Za-z][A-Za-z0-9 ._+-]{0,60}?)(?:\\s+(v?[\\d][\\w.\\-]*))?$', value)
                    name = gm[1].strip() if gm else value
                    version = gm[2] if gm and gm[2] else None
                    if self.replaces_generator and self.replaces_generator(a, name):
                        continue
                    if name.casefold() not in ('html5', 'notepad', 'vscode', 'draft'):
                        emit(name, version, 'likely', 'HTML generator metadata', category(name, 'other'))
            for name in CMS:
                m = re.search('<meta\\b[^>]*\\bname\\s*=\\s*["\\\']generator["\\\'][^>]*\\bcontent\\s*=\\s*["\\\']' + re.escape(name) + '(?:\\s+([\\d.]+))?', text, re.I)
                if m:
                    emit(name, m[1], 'likely', 'HTML generator metadata', 'cms')


class CMSAnalyzer(BaseAnalyzer):

    def __init__(self, name):
        self.name = name

    def supports(self, a):
        return StaticAnalyzer().supports(a)

    def analyze(self, a, emit):
        text = a.text()
        name = self.name
        if name == 'WordPress':
            m = re.search('\\bWordPress\\s+(\\d+\\.\\d+(?:\\.\\d+)?)\\b', text, re.I)
            if m and re.search(CMS[name], text, re.I):
                emit(name, m[1], 'likely', 'Local CMS version and characteristic reference', 'cms')
            for match in re.finditer('/wp-content/(plugins|themes)/([a-zA-Z0-9_-]+)(?:/|["\\\'])', text):
                emit(f"WordPress {('plugin' if match[1] == 'plugins' else 'theme')}: {match[2]}", None, 'likely', 'Local CMS component reference', 'cms_extension')
        elif name == 'Drupal':
            for match in re.finditer(r'/(?:sites/[^/]+/)?modules/(?:contrib/|custom/)?([a-zA-Z0-9_-]+)/', text):
                emit(f'Drupal module: {match[1]}', None, 'likely', 'Local CMS component reference', 'cms_extension')
        elif name == 'Joomla':
            for match in re.finditer(r'/components/(com_[a-zA-Z0-9_-]+)/', text):
                emit(f'Joomla component: {match[1]}', None, 'likely', 'Local CMS component reference', 'cms_extension')
