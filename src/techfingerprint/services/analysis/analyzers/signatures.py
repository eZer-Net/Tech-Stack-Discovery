"""Cookie and CSRF-field name signatures: passive framework hints."""
from dataclasses import dataclass
import re

from techfingerprint.services.analysis.analyzers.base import BaseAnalyzer

# Cookie names are passive technology evidence: framework sessions, WAFs and
# platforms announce themselves in Set-Cookie. Names only; values never leave
# the process.
COOKIE_TECH = {
    'phpsessid': ('PHP', 'language'),
    'jsessionid': ('Java', 'language'),
    'asp.net_sessionid': ('ASP.NET', 'framework'),
    'aspsessionid': ('ASP.NET', 'framework'),
    'laravel_session': ('Laravel', 'framework'),
    'csrftoken': ('Django', 'framework'),
    'csrfmiddlewaretoken': ('Django', 'framework'),
    'connect.sid': ('Express', 'framework'),
    'yiisession': ('Yii', 'framework'),
    'yii_csrf_token': ('Yii', 'framework'),
    'cf_clearance': ('Cloudflare', 'cdn'),
    '__cf_bm': ('Cloudflare', 'cdn'),
    '__cfruid': ('Cloudflare', 'cdn'),
    'xsrftoken': ('ASP.NET Core', 'framework'),
    'wordpress_logged_in': ('WordPress', 'cms'),
    'wordpress_test_cookie': ('WordPress', 'cms'),
    'drupal_session': ('Drupal', 'cms'),
}


@dataclass(frozen=True)
class CookieSignature:
    name: str
    category: str
    patterns: tuple[re.Pattern[str], ...]
    detail: str
    source_url: str
    false_positive: str
    related: str


def _names(*patterns):
    return tuple(re.compile(pattern) for pattern in patterns)


DOCUMENTED_COOKIE_SIGNATURES = (
    CookieSignature('AWS Application Load Balancer', 'load_balancer', _names('AWSALB', 'AWSALBCORS'),
                    'AWSALB and AWSALBCORS stickiness cookie names',
                    'https://docs.aws.amazon.com/elasticloadbalancing/latest/application/edit-target-group-attributes.html#sticky-sessions',
                    'The routing cookies can survive a downstream proxy.', 'AWS Elastic Load Balancing'),
    CookieSignature('WordPress', 'cms', _names(r'wordpress_(?:logged_in_|sec_)?[a-f0-9]{32}'),
                    'WordPress authentication cookie naming convention',
                    'https://developer.wordpress.org/reference/functions/wp_cookie_constants/',
                    'A compatible application may implement WordPress cookie conventions.', 'WordPress authentication'),
    CookieSignature('Matomo', 'analytics', _names('matomo_sessid'),
                    'Matomo opt-out session cookie name',
                    'https://matomo.org/faq/general/faq_146/',
                    'A site may forward the cookie from an embedded Matomo service.', 'Analytics consent'),
    CookieSignature('Auth.js', 'identity',
                    _names(r'(?:__Secure-)?authjs\.session-token(?:\.[0-9]{1,4})?',
                           r'(?:__Host-)?authjs\.csrf-token'),
                    'Auth.js session and CSRF cookie names',
                    'https://github.com/nextauthjs/next-auth/blob/main/packages/core/src/lib/utils/cookie.ts',
                    'Middleware can reproduce the default Auth.js naming convention.', 'Auth.js session handling'),
)


class CookieSignatureAnalyzer(BaseAnalyzer):
    """Read cookie names already recorded with each response."""

    def supports(self, a):
        return (a.source in ('http', 'har') and a.role == 'primary' and isinstance(a.security, dict)
                and bool(a.security.get('cookies', {}).get('names') or getattr(a, 'har_cookie_names', ())))

    def analyze(self, a, emit):
        header_names = a.security.get('cookies', {}).get('names', ())
        names = dict.fromkeys((*header_names, *getattr(a, 'har_cookie_names', ())))
        for name in names:
            match = COOKIE_TECH.get(name.casefold())
            if not match:
                continue
            tech, cat = match
            if tech:
                reason = (f'Cookie name Set-Cookie: {name}' if name in header_names
                          else f'HAR response cookie signature: HAR response.cookies name {name}')
                emit(tech, None, 'likely', reason, cat)

        for rule in DOCUMENTED_COOKIE_SIGNATURES:
            if all(any(pattern.fullmatch(name) for name in names) for pattern in rule.patterns):
                prefix = ('Documented cookie-name signature: ' if all(
                    any(pattern.fullmatch(name) for name in header_names) for pattern in rule.patterns)
                    else 'HAR response cookie signature: HAR response.cookies contributes to ')
                emit(rule.name, None, 'likely', prefix + rule.detail, rule.category)

    # Framework hints from CSRF-style form field names (recorded forms).
    CSRF_TECH = {
        'csrfmiddlewaretoken': ('Django', 'framework'),
        'authenticity_token': ('Ruby on Rails', 'framework'),
        '_token': ('Laravel', 'framework'),
        '_csrf': ('Spring', 'framework'),
        'yii_csrf_token': ('Yii', 'framework'),
        '__requestverificationtoken': ('ASP.NET', 'framework'),
    }

    @classmethod
    def csrf_evidence(cls, field_names):
        for name in field_names:
            match = cls.CSRF_TECH.get(name.casefold())
            if match:
                yield match[0], match[1], name
