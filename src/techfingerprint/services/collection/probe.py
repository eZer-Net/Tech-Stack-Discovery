"""Built-in directory probing: a default dictionary of common paths, an
optional operator-supplied wordlist, and robots.txt / sitemap.xml parsing.

Probing is a fallback, not a replacement for navigation: the engine first
follows the service's own pages, links and JS routes, and the dictionary
starts only when navigation cannot reach the requested depth. Probes are
ordinary GET navigation of root-relative paths inside the exact selected
origin. They consume the shared request budget and obey the page depth
chosen by the operator; candidates are generated only from pages whose
child depth is still allowed.
"""
from pathlib import Path
from urllib.parse import urljoin, urlsplit
import re

# Root-relative paths as a browser-like directory probe would request them.
# Entries ending in '/' target directories; file-like entries target known
# artifacts. This is a modest default; operators may supply a full wordlist.
DEFAULT_PROBE_PATHS = (
    '.env', '.git/HEAD', '.htaccess', '.well-known/security.txt',
    'about/', 'actuator', 'actuator/health', 'admin/', 'administrator/', 'api/',
    'api/v1/', 'app/', 'assets/', 'backup/', 'blog/', 'careers/', 'cgi-bin/',
    'company/', 'config/', 'contacts/', 'console/', 'css/', 'dashboard/', 'db/',
    'debug/', 'dev/', 'docs/', 'downloads/', 'email/', 'files/', 'fonts/',
    'img/', 'images/', 'info.php', 'jobs/', 'js/', 'json/', 'legal/', 'login/',
    'logout/', 'media/', 'member/', 'mobile/', 'new/', 'news/', 'old/',
    'panel/', 'phpinfo.php', 'phpmyadmin/', 'portal/', 'press/', 'privacy/',
    'private/', 'profile/', 'public/', 'register/', 'rest/', 'robots.txt',
    'rpc/', 'scripts/', 'search/', 'server-info/', 'server-status/', 'setup/',
    'shop/', 'site/', 'sitemap.xml', 'src/', 'staff/', 'stat/', 'static/',
    'stats/', 'status/', 'storage/', 'support/', 'swagger/', 'swagger.json',
    'temp/', 'templates/', 'terms/', 'test/', 'tests/', 'tmp/', 'update/',
    'upload/', 'uploads/', 'user/', 'v1/', 'vendor/', 'webmail/', 'wp-admin/',
    'wp-content/', 'wp-json/', 'wp-login.php',
)

ROBOT_PATH = 'robots.txt'
SITEMAP_PATH = 'sitemap.xml'


class PathProber:

    def __init__(self, policy):
        self.policy = policy
        self.entries = self._load_entries(policy)
        self.pages_seen = 0

    @staticmethod
    def _load_entries(policy):
        if policy.path_probe_wordlist:
            try:
                lines = Path(policy.path_probe_wordlist).read_text(encoding='utf-8-sig').splitlines()
            except OSError:
                return list(DEFAULT_PROBE_PATHS)
            entries = []
            for line in lines:
                entry = line.strip()
                if not entry or entry.startswith('#') or len(entry) > 512:
                    continue
                if any(c.isspace() or ord(c) < 32 for c in entry) or any(c in entry for c in '?#*{}[]\\') or '://' in entry:
                    continue
                if any(part in ('.', '..') for part in entry.split('/')):
                    continue
                entries.append('/' + entry.lstrip('/'))
            return entries or list(DEFAULT_PROBE_PATHS)
        return list(DEFAULT_PROBE_PATHS)

    def candidates(self, page_url: str) -> list[str]:
        """Round-robin slices of the wordlist so consecutive pages probe
        different segments instead of repeating the same first entries."""
        limit = self.policy.path_probe_per_page
        if not self.entries or limit <= 0:
            return []
        # A page under a subdirectory (for example /blog/post) probes both the
        # origin root and its own directory prefix.
        prefix = urlsplit(page_url).path.rsplit('/', 1)[0]
        bases = ['/'] if not prefix or prefix == '/' else ['/', prefix]
        window = self.entries[self.pages_seen * limit % len(self.entries):]
        window = window[:limit] if len(window) >= limit else window + self.entries[:limit - len(window)]
        self.pages_seen += 1
        result = []
        for base in bases:
            for entry in window:
                candidate = urljoin(_origin_root(page_url), base.lstrip('/') + entry.lstrip('/'))
                if candidate not in result:
                    result.append(candidate)
        return result


def _origin_root(url: str) -> str:
    p = urlsplit(url)
    return f'{p.scheme}://{p.netloc}/'


def parse_robots(body: str, base_url: str) -> tuple[list[str], list[str]]:
    """Return (probe_candidates, sitemap_urls) from a robots.txt body.

    Disallow/Allow entries are server-declared paths: far better probe
    candidates than dictionary guesses. Sitemap lines are absolute URLs.
    """
    candidates: list[str] = []
    sitemaps: list[str] = []
    for raw in body.splitlines():
        line = raw.split('#', 1)[0].strip()
        if not line or ':' not in line:
            continue
        field, _, value = line.partition(':')
        field = field.strip().lower()
        value = value.strip()
        if not value:
            continue
        if field in ('disallow', 'allow'):
            if value in ('/', '*') or any(c in value for c in '?*'):
                continue
            if not value.startswith('/'):
                continue
            candidate = urljoin(_origin_root(base_url), value)
            if not candidate.endswith('/'):
                candidate += '/'
            if candidate not in candidates:
                candidates.append(candidate)
        elif field == 'sitemap':
            try:
                normalized = urljoin(base_url, value)
            except ValueError:
                continue
            if normalized not in sitemaps:
                sitemaps.append(normalized)
    return candidates[:200], sitemaps[:20]


_SITEMAP_LOC = re.compile(r'<loc>\s*(.*?)\s*</loc>', re.I | re.S)


def parse_sitemap(body: str) -> list[str]:
    """Extract <loc> entries from a sitemap.xml body (urlset or sitemapindex)."""
    locs = []
    for raw in _SITEMAP_LOC.findall(body):
        value = raw.replace('<![CDATA[', '').replace(']]>', '').strip()
        if value.startswith(('http://', 'https://')) and len(value) <= 2048:
            locs.append(value)
    return locs[:500]
