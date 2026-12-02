"""Browser-like HTTP/1.1 and HTTP/2 exchange core.

Requests are shaped the way an ordinary browser shapes them: navigation and
resource fetches carry matching Accept / Sec-Fetch headers, a Referer when a
parent page is known, and session cookies are kept per origin. Form
submissions (GET by default, POST when policy allows) reuse the same redirect,
budget and TLS machinery. Only 429 rate limiting and redirect problems stop a
chain; 401/403/4xx/5xx bodies are preserved and analyzed like any other body.

Logging category: Technical Logs. The transport owns
``artifacts/http/exchanges.jsonl`` — the request/response exchange journal.
"""
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit
import httpx
import mimetypes
import re
import ssl
from pathlib import Path
from techfingerprint.shared.urls import normalize_url, origin, public_url
from techfingerprint.infrastructure.filesystem.jsonl import append_jsonl

_NAVIGATION_ACCEPT = 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'
_RESOURCE_ACCEPT = '*/*'
_REDIRECT_STATUSES = (301, 302, 303, 307, 308)

# Honest Accept-Encoding: only encodings this client can actually decode.
try:
    import brotli  # noqa: F401
    _BROTLI = True
except ImportError:
    _BROTLI = False
try:
    import zstandard  # noqa: F401
    _ZSTD = True
except ImportError:
    _ZSTD = False
_ACCEPT_ENCODING = 'gzip, deflate' + (', br' if _BROTLI else '') + (', zstd' if _ZSTD else '')

_CHROME_VERSION = re.compile(r'(?:Chrome|Chromium|Edg)/(\d+)')


def _client_hints(user_agent: str) -> dict:
    """Chrome-shaped UA-client hints that match the configured User-Agent.

    Chrome always sends them; Firefox sends no hints at all. Deriving hints
    only from a Chrome-like UA keeps the header set self-consistent for any
    operator-supplied agent string.
    """
    m = _CHROME_VERSION.search(user_agent)
    if not m:
        return {}
    version = m[1]
    return {
        'sec-ch-ua': f'"Chromium";v="{version}", "Google Chrome";v="{version}", "Not?A_Brand";v="24"',
        'sec-ch-ua-mobile': '?0',
        'sec-ch-ua-platform': '"macOS"',
    }


@dataclass
class Snapshot:
    url: str
    status: int
    headers: dict
    mime: str
    body: bytes
    complete: bool
    stop: str | None = None
    tls: dict | None = None
    protocol_version: str | None = None
    stop_code: str | None = None
    redirect_action: str | None = None
    redirect_target: str | None = None
    method: str = 'GET'
    set_cookies: int = 0
    # Outgoing Cookie header of this request, memory only (never journaled):
    # lets the engine recognize a fresh request state for a known URL.
    request_cookie: str = ''


def _dest_for(url: str) -> str:
    path = urlsplit(url).path.lower()
    if path.endswith(('.js', '.mjs', '.cjs')):
        return 'script'
    if path.endswith('.css'):
        return 'style'
    if path.endswith(('.png', '.jpg', '.jpeg', '.gif', '.webp', '.avif', '.svg', '.ico')):
        return 'image'
    if path.endswith(('.woff', '.woff2', '.ttf', '.otf')):
        return 'font'
    return 'empty'


def _sec_fetch_site(target: str, referer: str | None) -> str:
    if not referer:
        return 'none'
    try:
        return 'same-origin' if origin(target) == origin(referer) else 'cross-site'
    except (ValueError, TypeError):
        return 'cross-site'


def request_headers(url: str, *, navigation: bool, dependency: bool, referer: str | None, method: str = 'GET', user_agent: str | None = None) -> dict:
    """Assemble the complete header set an ordinary Chrome-like browser sends
    for this request, in the order Chrome sends it.

    Every header travels per-request (the HTTP client keeps no defaults), so
    the wire order matches a real browser and no library marker can leak.
    """
    agent = user_agent
    headers = _client_hints(agent) if agent else {}
    if navigation:
        if method == 'GET':
            headers['upgrade-insecure-requests'] = '1'
        headers['user-agent'] = agent
        headers['accept'] = _NAVIGATION_ACCEPT
        headers['sec-fetch-site'] = _sec_fetch_site(url, referer)
        headers['sec-fetch-mode'] = 'navigate'
        if referer:
            headers['sec-fetch-user'] = '?1'
        headers['sec-fetch-dest'] = 'document'
        headers['accept-encoding'] = _ACCEPT_ENCODING
        headers['accept-language'] = 'en-US,en;q=0.9'
        if referer:
            headers['referer'] = referer
    else:
        headers['user-agent'] = agent
        headers['accept'] = _RESOURCE_ACCEPT
        headers['sec-fetch-site'] = _sec_fetch_site(url, referer)
        headers['sec-fetch-mode'] = 'no-cors'
        headers['sec-fetch-dest'] = _dest_for(url)
        if referer:
            headers['referer'] = referer
        headers['accept-encoding'] = _ACCEPT_ENCODING
        headers['accept-language'] = 'en-US,en;q=0.9'
    return headers


class HttpSession:

    def __init__(self, policy, scope, budget, log):
        self.policy = policy
        self.scope = scope
        self.budget = budget
        self.log = log
        verify = ssl.create_default_context(cafile=str(Path(policy.ca_bundle).expanduser())) if policy.ca_bundle else True
        # No client-level default headers: every request carries the complete
        # browser-shaped set built by request_headers(), so nothing a library
        # adds by default (python-httpx markers, thin Accept-Encoding) leaks.
        self.client = httpx.Client(http2=True, verify=verify, trust_env=False, follow_redirects=False,
                                   timeout=httpx.Timeout(policy.read_timeout, connect=policy.connect_timeout),
                                   headers={})

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.client.close()

    def fetch(self, url, previously_attempted=(), previously_successful=(), *, navigation=False, dependency=False, referer=None):
        yield from self._exchange('GET', normalize_url(url), form_fields=None,
                                  previously_attempted=previously_attempted, previously_successful=previously_successful,
                                  navigation=navigation, dependency=dependency, referer=referer)

    def submit(self, method, url, fields, *, previously_attempted=(), previously_successful=(), referer=None):
        """Submit a discovered form with its declared fields; the caller resolves
        the CSRF value for this origin and passes it inside ``fields``."""
        method = method.upper()
        if method not in ('GET', 'POST'):
            method = 'GET'
        form_data = None
        if method == 'POST' and fields:
            form_data = {f.get('name', ''): (f.get('value') or '') for f in fields}
        yield from self._exchange(method, normalize_url(url), form_fields=form_data,
                                  previously_attempted=previously_attempted, previously_successful=previously_successful,
                                  navigation=True, dependency=False, referer=referer)

    def _exchange(self, method, start_url, *, form_fields, previously_attempted, previously_successful, navigation, dependency, referer):
        current = start_url
        hop_fields = form_fields
        visited = set()
        for hop in range(self.policy.max_redirects + 1):
            if not self.scope.allows(current):
                raise ValueError('outside scope')
            # URL alone is not a request identity: ordinary cookies may change.
            # Keep session state only in memory, never in diagnostic output.
            self.budget.begin()
            try:
                headers = request_headers(current, navigation=navigation, dependency=dependency, referer=referer, user_agent=self.policy.user_agent)
                with self.client.stream(method, current, headers=headers, data=hop_fields if method == 'POST' else None) as response:
                    outgoing_cookie = response.request.headers.get('cookie', '')
                    visited.add((method, current, outgoing_cookie))
                    headers_map = {k: response.headers.get_list(k) for k in set(response.headers.keys())}
                    mime = response.headers.get('content-type', mimetypes.guess_type(urlsplit(current).path)[0] or 'application/octet-stream').split(';')[0].strip().lower()
                    status = response.status_code
                    redirect = None
                    stop = None
                    observed_location = None
                    stop_code = None
                    redirect_reused = False
                    redirect_action = None
                    set_cookie_count = len(headers_map.get('set-cookie', []))
                    if status in _REDIRECT_STATUSES:
                        try:
                            redirect = normalize_url(urljoin(current, response.headers['location']))
                            observed_location = public_url(redirect)
                            next_method = 'GET' if status in (301, 302, 303) else method
                            next_fields = hop_fields if next_method == method else None
                            if not self.scope.allows(redirect) or (urlsplit(current).scheme == 'https' and urlsplit(redirect).scheme == 'http'):
                                stop_code = 'redirect_outside_scope'
                                stop = f'HTTP {status}: redirect outside authorized origin'
                            else:
                                redirect_request = self.client.build_request(next_method, redirect, data=next_fields if next_method == 'POST' else None)
                                if (next_method, redirect, redirect_request.headers.get('cookie', '')) in visited:
                                    stop_code = 'redirect_loop'
                                    stop = f'HTTP {status}: redirect loop (unchanged request state)'
                                elif redirect in previously_attempted and not any(u == redirect for _, u, _ in visited):
                                    previously_sent_cookie = redirect_request.headers.get('cookie', '')
                                    if previously_sent_cookie in previously_attempted[redirect]:
                                        # Same method, URL and outgoing cookie state:
                                        # the response would be identical.
                                        redirect_reused = redirect in previously_successful
                                        redirect = None
                                        if not redirect_reused:
                                            stop_code = 'redirect_target_previously_attempted'
                                            stop = f'HTTP {status}: redirect target previously attempted without a complete successful response'
                                    # A different outgoing cookie state is a new
                                    # request identity: follow it, like a browser
                                    # resending after a challenge round-trip.
                                elif hop >= self.policy.max_redirects:
                                    stop_code = 'redirect_limit'
                                    stop = f'HTTP {status}: redirect limit reached'
                            if stop_code:
                                redirect = None
                        except (ValueError, KeyError, httpx.InvalidURL, UnicodeError):
                            stop_code = 'invalid_redirect'
                            stop = f'HTTP {status}: invalid or missing Location'
                            redirect = None
                    elif status == 429:
                        stop_code = 'rate_limited'
                        stop = f'HTTP {status}: rate limited'
                    if status in _REDIRECT_STATUSES:
                        redirect_action = 'blocked' if stop_code else 'reused' if redirect_reused else 'follow'
                    append_jsonl(self.log, {'url': public_url(current), 'method': method, 'status': status, 'httpVersion': response.http_version, 'hop': hop, 'cookieSent': 'cookie' in response.request.headers, 'setCookieCount': set_cookie_count, 'stopCode': stop_code, 'headerNames': sorted(headers_map), 'stop': stop, 'location': observed_location, 'retryAfterPresent': 'retry-after' in headers_map, 'redirectReused': redirect_reused, 'redirectAction': redirect_action, 'queryPresent': bool(urlsplit(current).query)})
                    tls = None
                    stream = response.extensions.get('network_stream')
                    try:
                        ssl_obj = stream.get_extra_info('ssl_object') if stream else None
                        if ssl_obj:
                            from hashlib import sha256
                            certificate = ssl_obj.getpeercert(True)
                            tls = {'version': ssl_obj.version(), 'alpn': ssl_obj.selected_alpn_protocol(), 'cipher': ssl_obj.cipher()[0] if ssl_obj.cipher() else None, 'certificateSha256': sha256(certificate).hexdigest() if certificate else None}
                    except (OSError, ValueError):
                        # TLS metadata is supplemental; preserve the received HTTP response.
                        tls = None
                    cap = min(self.policy.max_artifact_bytes, self.policy.max_total_bytes_per_asset - self.budget.bytes)
                    data = bytearray()
                    complete = True
                    try:
                        for chunk in response.iter_bytes(chunk_size=65536):
                            if len(data) + len(chunk) > cap:
                                data.extend(chunk[:cap - len(data)])
                                complete = False
                                break
                            data.extend(chunk)
                    except (httpx.HTTPError, ValueError):
                        complete = False
                    self.budget.bytes += len(data)
                    snapshot = Snapshot(current, status, headers_map, mime, bytes(data), complete and status != 206, stop, tls, response.http_version, stop_code, redirect_action, observed_location, method, set_cookie_count, outgoing_cookie)
                    if redirect:
                        next_method = 'GET' if status in (301, 302, 303) else method
                        next_fields = hop_fields if next_method == method else None
                    else:
                        next_method = None
                        next_fields = None
                yield snapshot
            finally:
                self.budget.end()
            if not redirect:
                return
            method = next_method
            hop_fields = next_fields
            navigation = True
            current = redirect
