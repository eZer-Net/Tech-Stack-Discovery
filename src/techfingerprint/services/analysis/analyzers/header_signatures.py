"""Пассивные сигнатуры заголовков HTTP-ответа и первичные источники."""
from dataclasses import dataclass
from ipaddress import IPv6Address
import re


@dataclass(frozen=True)
class HeaderCheck:
    label: str
    pattern: re.Pattern

    @property
    def key(self):
        return self.label.lower()


@dataclass(frozen=True)
class HeaderSignature:
    name: str
    category: str
    checks: tuple[HeaderCheck, ...]
    source_url: str
    relationship: str
    false_positives: str
    replaces_banner: bool = False

    @property
    def evidence(self):
        return 'HTTP response header: ' + ' + '.join(check.label for check in self.checks)


def check(label, pattern):
    return HeaderCheck(label, re.compile(pattern, re.ASCII | re.IGNORECASE))


_VERSION = r'(?P<version>[0-9]{1,6}(?:\.[0-9]{1,6}){1,4})'
_UNSIGNED = r'[0-9]{1,20}'
_POSITIVE = r'[1-9][0-9]{0,18}'
_UUID = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
_BASE64 = r'[a-z0-9+/]{16,254}={0,2}'
_TOKEN = r'[a-z0-9][a-z0-9_-]{7,127}'
_DRUPAL_CACHE = r'HIT|MISS|UNCACHEABLE(?: \((?:poor cacheability|no cacheability)\))?'
_COUCH_REQUEST_ID = r'[a-z0-9_-]{1,36}'
_CLICKHOUSE_COUNTER = rf'"[a-z_][a-z0-9_]{{0,49}}"[ \t]*:[ \t]*"{_UNSIGNED}"'
_CLICKHOUSE_SUMMARY = rf'\{{(?=[^}}]*"read_rows"[ \t]*:)[ \t]*{_CLICKHOUSE_COUNTER}(?:[ \t]*,[ \t]*{_CLICKHOUSE_COUNTER}){{0,15}}[ \t]*\}}'
_MAX_VALUES = 16
_MAX_VALUE_LENGTH = 1024


HEADER_SIGNATURES = (
    HeaderSignature(
        'Cloudflare', 'cdn', (check('CF-Ray', r'[a-f0-9]{16,32}-[a-z]{3}'),),
        'https://developers.cloudflare.com/fundamentals/reference/http-headers/#cf-ray',
        'Edge/CDN request routing', 'A custom or forwarded Cloudflare request identifier.',
    ),
    HeaderSignature(
        'Cloudflare', 'cdn',
        (check('CF-Cache-Status', r'HIT|MISS|EXPIRED|STALE|BYPASS|REVALIDATED|UPDATING|DYNAMIC|NONE(?:/UNKNOWN)?|UNKNOWN'),),
        'https://developers.cloudflare.com/cache/concepts/cache-responses/',
        'Edge/CDN cache handling', 'An intermediary can replay or synthesize the cache status.',
    ),
    HeaderSignature(
        'Cloudflare Challenge Pages', 'waf', (check('CF-Mitigated', 'challenge'),),
        'https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/detect-response/',
        'A Cloudflare challenge response can come from several mitigation features.',
        'The header can be replayed. The challenge alone does not identify the triggering feature.',
    ),
    HeaderSignature(
        'Amazon CloudFront', 'cdn', (check('X-Amz-Cf-Id', r'[a-z0-9_-]{24,254}={0,2}'),),
        'https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/functions-tutorial.html',
        'CloudFront edge/CDN request handling', 'An upstream or cached CloudFront response can preserve its ID.',
    ),
    HeaderSignature(
        'Akamai', 'cdn', (check('X-Akamai-Request-ID', r'[a-f0-9]{4,32}(?:\.[a-f0-9]{4,32})?'),),
        'https://techdocs.akamai.com/edge-diagnostics/docs/pragma-headers',
        'Akamai edge diagnostics in a previously captured response',
        'An intermediary can pass through an Akamai diagnostic ID.',
    ),
    HeaderSignature(
        'Akamai', 'cdn', (check('Server', 'AkamaiGHost'),),
        'https://techdocs.akamai.com/edgeworkers/docs/common-errors',
        'Akamai edge server banner', 'An application can set the same Server banner.', replaces_banner=True,
    ),
    HeaderSignature(
        'Fastly', 'cdn',
        (check('X-Served-By', r'cache-[a-z0-9]{2,24}-[a-z]{3}[0-9]{0,2}(?:[ \t]*,[ \t]*cache-[a-z0-9]{2,24}-[a-z]{3}[0-9]{0,2}){0,7}'),
         check('X-Cache', r'(?:HIT|MISS)(?:[ \t]*,[ \t]*(?:HIT|MISS)){0,7}')),
        'https://www.fastly.com/documentation/guides/full-site-delivery/caching/checking-cache/',
        'Fastly CDN cache nodes and their cache result',
        'Cache hosts with the same naming convention and generic HIT/MISS fields can collide.',
    ),
    HeaderSignature(
        'Azure Front Door', 'cdn', (check('X-Azure-Ref', _BASE64),),
        'https://learn.microsoft.com/en-us/azure/frontdoor/front-door-http-headers-protocol#from-the-front-door-to-the-client',
        'Front Door edge routing', 'A reference from a Microsoft edge can be forwarded or copied.',
    ),
    HeaderSignature(
        'Vercel', 'cloud_platform', (check('X-Vercel-Cache', r'HIT|MISS|STALE|PRERENDER|REVALIDATED'),),
        'https://vercel.com/docs/headers/response-headers#x-vercel-cache',
        'Vercel deployment CDN cache', 'A proxy can forward the Vercel cache value.',
    ),
    HeaderSignature(
        'Vercel', 'cloud_platform', (check('Server', 'Vercel'),),
        'https://vercel.com/docs/headers/response-headers#server-vercel',
        'Vercel deployment server banner', 'An arbitrary server can set the same banner.', replaces_banner=True,
    ),
    HeaderSignature(
        'Netlify', 'cloud_platform', (check('X-Nf-Request-ID', _TOKEN),),
        'https://answers.netlify.com/t/support-guide-netlify-support-asked-for-the-x-nf-request-id-header-what-is-it-and-how-do-i-find-it/4385',
        'Netlify edge request handling', 'A route proxied from Netlify may preserve its request ID.',
    ),
    HeaderSignature(
        'Fly.io', 'cloud_platform', (check('Fly-Request-ID', r'[0-9a-z]{26}-[a-z]{3}'),),
        'https://fly.io/changelog/agents-can-now-send-us-feedback/',
        'Fly Proxy request handling', 'An application or intermediary can forward a Fly Proxy identifier.',
    ),
    HeaderSignature(
        'Render', 'cloud_platform', (check('Rndr-Id', _TOKEN),),
        'https://render.com/docs/logging#tracing-with-requestid-and-rndr-id',
        'Render web service request handling', 'A downstream proxy can preserve the Render identifier.',
    ),
    HeaderSignature(
        'Railway', 'cloud_platform',
        (check('X-Railway-Edge', r'railway/[a-z0-9-]{2,40}'), check('X-Railway-Request-Id', _TOKEN)),
        'https://docs.railway.com/deployments/troubleshooting/slow-deployments',
        'Railway edge and request routing', 'A proxy can forward both Railway response fields.',
    ),
    HeaderSignature(
        'Pantheon', 'cloud_platform', (check('X-Pantheon-Styx-Hostname', r'styx-[a-z0-9]+(?:-[a-z0-9]+){1,8}'),),
        'https://docs.pantheon.io/debug-cache',
        'Pantheon Styx cache tier', 'The Styx response header can be cached by a different tier.',
    ),
    HeaderSignature(
        'Amazon S3', 'object_storage',
        (check('X-Amz-Request-Id', r'[a-z0-9]{12,64}'), check('X-Amz-Id-2', _BASE64)),
        'https://docs.aws.amazon.com/AmazonS3/latest/developerguide/get-request-ids.html',
        'S3 object storage request handling', 'S3-compatible storage can reproduce both request ID headers.',
    ),
    HeaderSignature(
        'Azure Blob Storage', 'object_storage',
        (check('X-Ms-Request-Id', _UUID), check('X-Ms-Blob-Type', r'BlockBlob|PageBlob|AppendBlob')),
        'https://learn.microsoft.com/en-us/rest/api/storageservices/get-blob',
        'Azure Blob Storage object response', 'A storage emulator can implement the Azure Blob REST API.',
    ),
    HeaderSignature(
        'Google Cloud Storage', 'object_storage',
        (check('X-Goog-Generation', _POSITIVE), check('X-Goog-Metageneration', _POSITIVE)),
        'https://docs.cloud.google.com/storage/docs/xml-api/reference-headers',
        'Cloud Storage object and metadata generations', 'An emulator can implement the same Cloud Storage API.',
    ),
    HeaderSignature(
        'Amazon API Gateway', 'api_gateway', (check('X-Amz-Apigw-Id', r'[a-z0-9+/_-]{8,126}={0,2}'),),
        'https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-access-logging.html',
        'API Gateway REST request processing', 'An intermediary can preserve a gateway-generated reference.',
    ),
    HeaderSignature(
        'AWS Application Load Balancer', 'load_balancer', (check('Server', r'awselb/2\.0'),),
        'https://docs.aws.amazon.com/elasticloadbalancing/latest/application/header-modification.html',
        'ALB response banner. Its fixed token does not disclose a release version.',
        'A custom Server header can imitate the ALB banner.', replaces_banner=True,
    ),
    HeaderSignature(
        'AWS WAF', 'waf', (check('X-Amzn-Waf-Action', 'challenge|captcha'),),
        'https://docs.aws.amazon.com/waf/latest/developerguide/waf-captcha-and-challenge-actions.html',
        'AWS WAF CAPTCHA or challenge response', 'Another responder can replay the header.',
    ),
    HeaderSignature(
        'Sucuri Website Firewall', 'waf',
        (check('X-Sucuri-Id', r'[0-9]{2,12}'), check('X-Sucuri-Cache', 'HIT|MISS|BYPASS|REVALIDATED|EXPIRED')),
        'https://docs.sucuri.net/website-firewall/troubleshooting/investigating-cache-headers/',
        'Sucuri firewall edge and cache response', 'A secondary layer can forward the Sucuri cache headers.',
    ),
    HeaderSignature(
        'Kong Gateway', 'api_gateway',
        (check('X-Kong-Proxy-Latency', _UNSIGNED), check('X-Kong-Upstream-Latency', _UNSIGNED)),
        'https://developer.konghq.com/gateway/traffic-control/proxying/',
        'Kong Gateway upstream proxying', 'A proxy can forward timing fields inserted by an upstream gateway.',
    ),
    HeaderSignature(
        'Kong Gateway', 'api_gateway', (check('Via', rf'kong/{_VERSION}'),),
        'https://developer.konghq.com/gateway/traffic-control/proxying/',
        'Kong Gateway hop with explicitly reported version', 'A proxy can supply a custom hop token.',
    ),
    HeaderSignature(
        'Envoy', 'reverse_proxy', (check('X-Envoy-Upstream-Service-Time', _UNSIGNED),),
        'https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/router_filter#x-envoy-upstream-service-time',
        'Envoy proxying. Several products use Envoy and expose this field.',
        'A forwarded Envoy timing field does not identify its placement or the product embedding Envoy.',
    ),
    HeaderSignature(
        'Varnish Cache', 'reverse_proxy',
        (check('Via', rf'(?:HTTP/)?[0-9]+(?:\.[0-9]+)?[ \t]+varnish(?:[ \t]+\(Varnish/{_VERSION}\))?'),
         check('X-Varnish', rf'{_UNSIGNED}(?:[ \t]+{_UNSIGNED})?')),
        'https://docs.varnish-software.com/book/operations/logging/',
        'Varnish intermediary. Its Via comment can carry a version.',
        'A proxy can forward or imitate a Varnish response.',
    ),
    HeaderSignature(
        'Google Cloud Identity-Aware Proxy', 'identity', (check('X-Goog-IAP-Generated-Response', 'true'),),
        'https://docs.cloud.google.com/iap/docs/query-parameters-and-headers-howto#detecting_responses_from_iap',
        'Response generated by the IAP identity gateway', 'A responder can synthesize the same marker.',
    ),
    HeaderSignature(
        'Okta', 'identity', (check('X-Okta-Request-Id', _TOKEN),),
        'https://developer.okta.com/docs/api#request-debugging',
        'Okta API response', 'Okta responses can be proxied by an application.',
    ),
    HeaderSignature(
        'New Relic', 'observability', (check('X-NewRelic-App-Data', _BASE64),),
        'https://docs.newrelic.com/docs/apm/transactions/cross-application-traces/introduction-cross-application-traces/',
        'New Relic cross-application tracing', 'A captured or proxied trace response can carry the same field.',
    ),
    HeaderSignature(
        'Dynatrace OneAgent', 'observability',
        (check('X-dtAgentId', r'[a-z0-9][a-z0-9_,:./-]{3,127}'), check('X-dtHealthCheck', r'[ -~]{1,128}')),
        'https://docs.dynatrace.com/docs/observe/digital-experience/rum/infrastructure-requirements#headers',
        'Dynatrace OneAgent RUM health check response',
        'Diagnostics can come from a different instrumented tier.',
    ),
    HeaderSignature(
        'ASP.NET', 'framework', (check('X-AspNet-Version', _VERSION),),
        'https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/aspnet/development/cannot-use-session-state-server',
        'Classic ASP.NET runtime version header', 'The header can be retained or manually set by an intermediary.',
    ),
    HeaderSignature(
        'ASP.NET MVC', 'framework', (check('X-AspNetMvc-Version', _VERSION),),
        'https://github.com/aspnet/AspNetWebStack/blob/main/src/System.Web.Mvc/MvcHandler.cs',
        'Classic ASP.NET MVC handler version', 'A custom or forwarded declaration may be stale.',
    ),
    HeaderSignature(
        'Next.js', 'framework', (check('X-Nextjs-Cache', 'HIT|MISS|STALE'),),
        'https://nextjs.org/docs/15/pages/api-reference/components/image-legacy#caching-behavior',
        'Next.js-generated cache status', 'A CDN or Next.js adapter can relay the status for another origin.',
    ),
    HeaderSignature(
        'Drupal', 'cms', (check('X-Drupal-Dynamic-Cache', _DRUPAL_CACHE),),
        'https://api.drupal.org/api/drupal/core%21modules%21jsonapi%21tests%21src%21Functional%21ResourceTestBase.php/function/ResourceTestBase%3A%3AgenerateDynamicPageCacheExpectedHeaderValue/main',
        'Drupal dynamic page cache', 'A reverse proxy can retain Drupal page cache metadata.',
    ),
    HeaderSignature(
        'Strapi', 'cms', (check('X-Powered-By', r'Strapi <strapi\.io>'),),
        'https://github.com/strapi/strapi/blob/main/packages/core/core/src/middlewares/powered-by.ts#L6-L16',
        'Strapi headless CMS default powered-by banner', 'A custom or forwarded response can carry the banner.',
    ),
    HeaderSignature(
        'WordPress', 'cms', (check('X-WP-Total', _UNSIGNED), check('X-WP-TotalPages', _UNSIGNED)),
        'https://developer.wordpress.org/rest-api/using-the-rest-api/pagination/',
        'WordPress REST API pagination', 'A compatible API can reproduce the pagination contract.',
    ),
    HeaderSignature(
        'Magento', 'cms', (check('X-Magento-Cache-Debug', 'HIT|MISS'),),
        'https://experienceleague.adobe.com/en/docs/commerce-operations/configuration-guide/cache/varnish/config-varnish-final',
        'Magento Open Source or Adobe Commerce cache processing',
        'The field can be set by a cache configured for the application.',
    ),
    HeaderSignature(
        'LiteSpeed Cache', 'web_server', (check('X-LiteSpeed-Cache', r'(?:hit|miss)(?:,[ \t]*litemage)?'),),
        'https://docs.litespeedtech.com/lscache/start/',
        'LiteSpeed caching layer', 'A downstream proxy can retain a LiteSpeed cache outcome.',
    ),
    HeaderSignature(
        'PageSpeed Module', 'web_server', (check('X-Mod-Pagespeed', rf'on|{_VERSION}'),),
        'https://modpagespeed.com/docs/is-it-working/',
        'PageSpeed Apache module response. A bare on value has no version.',
        'The response field can be configured or relayed.',
    ),
    HeaderSignature(
        'PageSpeed Module', 'web_server', (check('X-Page-Speed', rf'on|{_VERSION}'),),
        'https://modpagespeed.com/docs/is-it-working/',
        'PageSpeed module response shared by nginx and IIS.',
        'The declaration does not identify which server embeds the module.',
    ),
    HeaderSignature(
        'Apache Tomcat', 'application_server', (check('Server', r'Apache-Coyote/1\.1'),),
        'https://tomcat.apache.org/tomcat-10.1-doc/security-howto.html#Connectors',
        'Historical Tomcat connector banner. The 1.1 token does not identify a Tomcat release.',
        'A custom Server header can imitate this banner.', replaces_banner=True,
    ),
    HeaderSignature(
        'Phusion Passenger', 'application_server',
        (check('X-Powered-By', rf'Phusion Passenger(?:[ \t]+{_VERSION})?'),),
        'https://www.phusionpassenger.com/library/config/apache/reference/#passengershowversioninheader',
        'Passenger application server. Multiple web servers and runtimes can host it.',
        'An intermediary can pass through a Passenger banner.', replaces_banner=True,
    ),
    HeaderSignature(
        'Apache Traffic Server', 'reverse_proxy', (check('Server', rf'ApacheTrafficServer/{_VERSION}'),),
        'https://docs.trafficserver.apache.org/en/7.1.x/admin-guide/files/records.config.en.html',
        'Apache Traffic Server banner with explicitly reported version',
        'A custom Server header can imitate the configured banner.', replaces_banner=True,
    ),
    HeaderSignature(
        'Jenkins', 'application_server', (check('X-Jenkins', _VERSION),),
        'https://www.jenkins.io/doc/book/using/remote-access-api/#detecting-jenkins-version',
        'Jenkins application response with explicitly disclosed version',
        'A custom or forwarded Jenkins declaration may be stale.',
    ),
    HeaderSignature(
        'ClickHouse', 'database',
        (check('X-ClickHouse-Query-Id', _UUID), check('X-ClickHouse-Summary', _CLICKHOUSE_SUMMARY)),
        'https://clickhouse.com/docs/concepts/features/connect-to-clickhouse/protocols/http',
        'ClickHouse HTTP query response',
        'A proxy or ClickHouse-compatible service can emit both response headers.',
    ),
    HeaderSignature(
        'Apache CouchDB', 'database',
        (check('X-Couch-Request-ID', _COUCH_REQUEST_ID), check('X-CouchDB-Body-Time', rf'{_UNSIGNED}(?:\.[0-9]{{1,10}})?')),
        'https://docs.couchdb.org/en/stable/api/basics.html#response-headers',
        'CouchDB request correlation and body processing', 'The request ID can be supplied by the client.',
    ),
    HeaderSignature(
        'Apache CouchDB', 'database',
        (check('Server', rf'CouchDB(?:/{_VERSION}(?:-[a-f0-9]{{6,40}})?)?[ \t]+\((?:Erlang OTP|Erlang/OTP)(?:/[0-9.]{{1,12}})?\)'),
         check('X-Couch-Request-ID', _COUCH_REQUEST_ID)),
        'https://docs.couchdb.org/en/stable/api/server/common.html',
        'CouchDB server banner and request correlation',
        'A compatible HTTP API can reproduce the CouchDB banner and request identifier.', replaces_banner=True,
    ),
    HeaderSignature(
        'InfluxDB', 'database',
        (check('X-Influxdb-Version', _VERSION), check('X-Influxdb-Build', 'OSS|Core|Enterprise')),
        'https://docs.influxdata.com/platform/identify-version/',
        'InfluxDB HTTP service version and build family', 'An intermediary can forward a stale version header.',
    ),
    HeaderSignature(
        'Elasticsearch', 'database', (check('X-Elastic-Product', 'Elasticsearch'),),
        'https://github.com/elastic/elasticsearch-py/blob/main/elasticsearch/_sync/client/_base.py',
        'Elasticsearch REST product declaration', 'A compatible endpoint or intermediary can set the same header.',
    ),
    HeaderSignature(
        'OpenSearch', 'database',
        (check('X-OpenSearch-Version', rf'OpenSearch/{_VERSION}[ \t]+\(opensearch\)'),),
        'https://docs.opensearch.org/latest/install-and-configure/configuring-opensearch/network-settings/',
        'OpenSearch version declaration with matching distribution token.',
        'An intermediary can reuse the version declaration in a generated response.',
    ),
    HeaderSignature(
        'PostgREST', 'api_gateway', (check('Server', rf'postgrest/{_VERSION}'),),
        'https://docs.postgrest.org/en/stable/references/observability.html',
        'PostgREST API server version', 'A custom Server header can imitate the PostgREST banner.',
        replaces_banner=True,
    ),
)

_FIELDS = frozenset(probe.key for rule in HEADER_SIGNATURES for probe in rule.checks) | {'alt-svc'}
_REPLACED_BANNERS = tuple(rule for rule in HEADER_SIGNATURES if rule.replaces_banner)
_VIA_PARTS = re.compile(r'\((?:[^()\\]|\\.)*\)|[^(),\\]+|,')
_QUOTED = r'"(?:[^"\\]|\\.)*"'
_ALT_SVC_PARTS = re.compile(rf'{_QUOTED}|[^",]+|,')
_HTTP_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_ALT_SVC_PARAMETER = re.compile(rf'[ \t]*;[ \t]*({_HTTP_TOKEN})=({_HTTP_TOKEN}|{_QUOTED})')
_HTTP3_AUTHORITY = re.compile(r'h3="(?P<host>[a-zA-Z0-9.\[\]:-]{0,253}):(?P<port>[0-9]{1,5})"')
_HOST_LABEL = r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
_ALT_SVC_HOST = re.compile(rf'(?:{_HOST_LABEL}\.)*{_HOST_LABEL}\.?')


def _list_members(value, parts):
    """Разделяем значения по запятым вне комментариев Via или кавычек Alt-Svc."""
    members = []
    start = end = 0
    for part in parts.finditer(value):
        if part.start() != end:
            return ()
        end = part.end()
        if part[0] == ',':
            members.append(value[start:part.start()].strip(' \t'))
            start = end
    if end != len(value):
        return ()
    members.append(value[start:].strip(' \t'))
    return members


def _valid_alt_svc_host(host):
    if host.startswith('[') and host.endswith(']'):
        try:
            IPv6Address(host[1:-1])
        except ValueError:
            return False
        return True
    return not host or _ALT_SVC_HOST.fullmatch(host) is not None


def _http3_alternative(value):
    match = _HTTP3_AUTHORITY.match(value)
    if not match or not 1 <= int(match['port']) <= 65535 or not _valid_alt_svc_host(match['host']):
        return False
    end = match.end()
    for parameter in _ALT_SVC_PARAMETER.finditer(value, end):
        if parameter.start() != end:
            return False
        key, raw = parameter.groups()
        if key.lower() == 'ma':
            age = raw.strip('"')
            if not age.isascii() or not age.isdecimal() or not age.lstrip('0'):
                return False
        end = parameter.end()
    return end == len(value)


def _advertises_http3(values):
    # RFC 9114 § 3.1.1 и RFC 7838 § 3. Объявление h3 не подтверждает подключение.
    alternatives = [member for value in values for member in _list_members(value, _ALT_SVC_PARTS)]
    return 'clear' not in alternatives and any(_http3_alternative(member) for member in alternatives)


def _eligible_values(headers):
    selected = {}
    for key, values in headers.items():
        if not isinstance(key, str) or len(key) > 40 or not isinstance(values, (list, tuple)):
            continue
        key = key.lower()
        if key not in _FIELDS:
            continue
        bucket = selected.setdefault(key, [])
        for value in values[:_MAX_VALUES - len(bucket)]:
            if not isinstance(value, str) or not 0 < len(value) <= _MAX_VALUE_LENGTH:
                continue
            if '\r' in value or '\n' in value or '\0' in value:
                continue
            value = value.strip(' \t')
            if value:
                bucket.append(value)
    return selected


def match_header_signatures(headers):
    """Сопоставляем записанный HTTP-ответ. Сырые значения заголовков не возвращаем."""
    selected = _eligible_values(headers)
    if 'via' in selected:
        selected['via'] = tuple(hop for value in selected['via'] for hop in _list_members(value, _VIA_PARTS))
    evidence = []
    for rule in HEADER_SIGNATURES:
        versions = set()
        for probe in rule.checks:
            matches = [match for value in selected.get(probe.key, ())
                       if (match := probe.pattern.fullmatch(value))]
            if not matches:
                break
            versions.update(version for match in matches if (version := match.groupdict().get('version')))
        else:
            evidence.extend((rule.name, version, 'likely', rule.evidence, rule.category)
                            for version in sorted(versions) or (None,))
    if 'alt-svc' in selected and _advertises_http3(selected['alt-svc']):
        evidence.append(('HTTP/3 (advertised)', None, 'unsure', 'HTTP/3 advertised by Alt-Svc', 'protocol'))
    return tuple(evidence)


def replaces_legacy_banner(key, value, observations):
    """Проверяем, представлен ли этот баннер документированной сигнатурой."""
    return any((rule.name, rule.evidence) in observations and (probe := rule.checks[0]).key == key
               and probe.pattern.fullmatch(value.strip(' \t'))
               for rule in _REPLACED_BANNERS)
