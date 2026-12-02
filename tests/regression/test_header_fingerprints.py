import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace

from techfingerprint.services.analysis.analyzers.header_signatures import match_header_signatures
from techfingerprint.services.analysis.analyzers.headers import HeaderAnalyzer
from techfingerprint.services.analysis.source_notes import SourceNotesCatalog
from techfingerprint.services.artifacts.store import ArtifactStore
from techfingerprint.shared.models import AssetRecord, ServiceEndpoint


CASES = (
    ('Cloudflare', 'cdn', None,
     {'CF-Ray': ['8a1b2c3d4e5f6078-SJC']}, {'CF-Ray': ['trace-id']}),
    ('Cloudflare', 'cdn', None,
     {'CF-Cache-Status': ['DYNAMIC']}, {'CF-Cache-Status': ['HIT by other']}),
    ('Cloudflare Challenge Pages', 'waf', None,
     {'CF-Mitigated': ['challenge']}, {'CF-Mitigated': ['challenge-disabled']}),
    ('Amazon CloudFront', 'cdn', None,
     {'X-Amz-Cf-Id': ['nNDR-fX4csbRoAgtQJ16u0rTDz9FZWT-Mk93KgoxnfzDlTUh3flmzA==']},
     {'X-Amz-Cf-Id': ['us-east-1']}),
    ('Akamai', 'cdn', None,
     {'X-Akamai-Request-ID': ['1b2c3d.5e6f']}, {'X-Akamai-Request-ID': ['foo://bar']}),
    ('Akamai', 'cdn', None,
     {'Server': ['AkamaiGHost']}, {'Server': ['OtherAkamaiGHost']}),
    ('Fastly', 'cdn', None,
     {'X-Served-By': ['cache-jfk1041-JFK, cache-ord1720-ORD'], 'X-Cache': ['HIT, MISS']},
     {'X-Served-By': ['cache-jfk1041-JFK'], 'X-Cache': ['TCP_HIT']}),
    ('Azure Front Door', 'cdn', None,
     {'X-Azure-Ref': ['0zxV+XAAAAABKMMOjBv2NT4TY6SQVjC0zV1NURURHRTA2MTkA']},
     {'X-Azure-FDID': ['a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1'], 'X-Cache': ['TCP_HIT']}),
    ('Vercel', 'cloud_platform', None,
     {'X-Vercel-Cache': ['PRERENDER']}, {'X-Vercel-Cache': ['HIT from other cache']}),
    ('Vercel', 'cloud_platform', None,
     {'Server': ['Vercel']}, {'Server': ['Vercel-compatible']}),
    ('Netlify', 'cloud_platform', None,
     {'X-Nf-Request-Id': ['01G8DBK5YYG8WYDKGCYTB0S81Q']}, {'X-Nf-Request-Id': ['a b']}),
    ('Fly.io', 'cloud_platform', None,
     {'Fly-Request-Id': ['01HXDZ405TW2RTB0HW2NZEXKBH-ord']}, {'Fly-Request-Id': ['test']}),
    ('Render', 'cloud_platform', None,
     {'Rndr-Id': ['b214ba20-9a2f-4d19']}, {'Rndr-Id': ['abc/path']}),
    ('Railway', 'cloud_platform', None,
     {'X-Railway-Edge': ['railway/us-west2'], 'X-Railway-Request-Id': ['AZBkuy_dQc2g_']},
     {'X-Railway-Edge': ['railway/us-west2']}),
    ('Pantheon', 'cloud_platform', None,
     {'X-Pantheon-Styx-Hostname': ['styx-fe1-a-789d66bff9-tztp6']},
     {'X-Pantheon-Styx-Hostname': ['other-fe1-a-789d66bff9-tztp6']}),
    ('Amazon S3', 'object_storage', None,
     {'X-Amz-Request-Id': ['79104EXAMPLEB723'], 'X-Amz-Id-2': ['aabbCDEF0123456789AbcDEFG/abc+ef=']},
     {'X-Amz-Request-Id': ['79104EXAMPLEB723']}),
    ('Azure Blob Storage', 'object_storage', None,
     {'X-Ms-Request-Id': ['820e05b0-d01e-00e2-40da-136810000000'], 'X-Ms-Blob-Type': ['BlockBlob']},
     {'X-Ms-Request-Id': ['820e05b0-d01e-00e2-40da-136810000000'], 'X-Ms-Version': ['2023-11-03']}),
    ('Google Cloud Storage', 'object_storage', None,
     {'X-Goog-Generation': ['1360044097835000'], 'X-Goog-Metageneration': ['3']},
     {'X-Goog-Generation': ['1360044097835000'], 'X-Goog-Metageneration': ['0']}),
    ('Amazon API Gateway', 'api_gateway', None,
     {'X-Amz-Apigw-Id': ['fYAdoE6tIAMFpgA=']}, {'X-Amzn-RequestId': ['820e05b0-d01e-00e2-40da-136810000000']}),
    ('AWS Application Load Balancer', 'load_balancer', None,
     {'Server': ['awselb/2.0']}, {'Server': ['awselb/2.1']}),
    ('AWS WAF', 'waf', None,
     {'X-Amzn-Waf-Action': ['captcha']}, {'X-Amzn-Waf-Action': ['captcha-or-allow']}),
    ('Sucuri Website Firewall', 'waf', None,
     {'X-Sucuri-Id': ['11012'], 'X-Sucuri-Cache': ['HIT']}, {'X-Sucuri-Cache': ['HIT']}),
    ('Kong Gateway', 'api_gateway', None,
     {'X-Kong-Proxy-Latency': ['1'], 'X-Kong-Upstream-Latency': ['28']},
     {'X-Kong-Proxy-Latency': ['1'], 'X-Kong-Upstream-Latency': ['NaN']}),
    ('Kong Gateway', 'api_gateway', '3.9.1',
     {'Via': ['1.1 proxy (cache, comment), kong/3.9.1']},
     {'Via': ['1.1 proxy (cache, kong/3.9.1, comment)']}),
    ('Envoy', 'reverse_proxy', None,
     {'X-Envoy-Upstream-Service-Time': ['12']}, {'X-Envoy-Upstream-Service-Time': ['-12']}),
    ('Varnish Cache', 'reverse_proxy', '6.0',
     {'Via': ['1.1 varnish (Varnish/6.0)'], 'X-Varnish': ['22 18']},
     {'Via': ['1.1 other (Varnish/6.0)'], 'X-Varnish': ['22 18']}),
    ('Google Cloud Identity-Aware Proxy', 'identity', None,
     {'X-Goog-IAP-Generated-Response': ['true']}, {'X-Goog-IAP-Generated-Response': ['false']}),
    ('Okta', 'identity', None,
     {'X-Okta-Request-Id': ['reqVy8wsvmBQN27h4soUE3ZEnA']}, {'X-Okta-Request-Id': ['req invalid']}),
    ('New Relic', 'observability', None,
     {'X-NewRelic-App-Data': ['AAMTUHKzgFEHRkIASE9TVA==']}, {'X-NewRelic-App-Data': ['# trace-id']}),
    ('Dynatrace OneAgent', 'observability', None,
     {'X-dtAgentId': ['AGENT12345'], 'X-dtHealthCheck': ['OK']},
     {'X-dtHealthCheck': ['OK'], 'Server-Timing': ['db;dur=12']}),
    ('ASP.NET', 'framework', '4.0.30319',
     {'X-AspNet-Version': ['4.0.30319']}, {'X-AspNet-Version': ['4.0.30319 or newer']}),
    ('ASP.NET MVC', 'framework', '5.2',
     {'X-AspNetMvc-Version': ['5.2']}, {'X-AspNetMvc-Version': ['v5.2/']}),
    ('Next.js', 'framework', None,
     {'X-Nextjs-Cache': ['STALE']}, {'X-Nextjs-Cache': ['STALE-IF-ERROR']}),
    ('Drupal', 'cms', None,
     {'X-Drupal-Dynamic-Cache': ['UNCACHEABLE (poor cacheability)']},
     {'X-Drupal-Dynamic-Cache': ['CUSTOM']}),
    ('Strapi', 'cms', None,
     {'X-Powered-By': ['Strapi <strapi.io>']}, {'X-Powered-By': ['Strapi <strapi.io.example.test>']}),
    ('WordPress', 'cms', None,
     {'X-WP-Total': ['23'], 'X-WP-TotalPages': ['3']}, {'X-WP-Total': ['23']}),
    ('Magento', 'cms', None,
     {'X-Magento-Cache-Debug': ['HIT']}, {'X-Magento-Cache-Debug': ['DISABLED']}),
    ('LiteSpeed Cache', 'web_server', None,
     {'X-LiteSpeed-Cache': ['hit,litemage']}, {'X-LiteSpeed-Cache': ['hit-from-upstream']}),
    ('PageSpeed Module', 'web_server', '1.14.36.1',
     {'X-Mod-Pagespeed': ['1.14.36.1']}, {'X-Mod-Pagespeed': ['off']}),
    ('PageSpeed Module', 'web_server', None,
     {'X-Page-Speed': ['on']}, {'X-Page-Speed': ['off']}),
    ('Apache Tomcat', 'application_server', None,
     {'Server': ['Apache-Coyote/1.1']}, {'Server': ['Apache-Coyote/2.0']}),
    ('Phusion Passenger', 'application_server', '5.0.13',
     {'X-Powered-By': ['Phusion Passenger 5.0.13']}, {'X-Powered-By': ['My Phusion Passenger 5.0.13']}),
    ('Apache Traffic Server', 'reverse_proxy', '6.0.0',
     {'Server': ['ApacheTrafficServer/6.0.0']}, {'Server': ['ApacheTrafficServer/unknown']}),
    ('Jenkins', 'application_server', '2.479.3',
     {'X-Jenkins': ['2.479.3']}, {'X-Jenkins': ['2.479.3 build private']}),
    ('ClickHouse', 'database', None,
     {'X-ClickHouse-Query-Id': ['ec0d8ec6-efc4-4e1d-a14f-b748e01f5294'],
      'X-ClickHouse-Summary': ['{"read_rows":"1","read_bytes":"1","elapsed_ns":"4505959"}']},
     {'X-ClickHouse-Query-Id': ['ec0d8ec6-efc4-4e1d-a14f-b748e01f5294'],
      'X-ClickHouse-Summary': ['{"read_rows":"private","elapsed_ns":"4505959"}']}),
    ('Apache CouchDB', 'database', None,
     {'X-Couch-Request-ID': ['c57a3b2787'], 'X-CouchDB-Body-Time': ['2.39']},
     {'X-Couch-Request-ID': ['c57a3b2787']}),
    ('Apache CouchDB', 'database', '3.5.1',
     {'Server': ['CouchDB/3.5.1 (Erlang OTP/26)'], 'X-Couch-Request-ID': ['c57a3b2787']},
     {'Server': ['CouchDB/3.5.1 (Erlang OTP/26)'], 'X-Request-ID': ['c57a3b2787']}),
    ('InfluxDB', 'database', '3.8.0',
     {'X-Influxdb-Version': ['3.8.0'], 'X-Influxdb-Build': ['Core']},
     {'X-Influxdb-Version': ['3.8.0'], 'X-Influxdb-Build': ['test']}),
    ('Elasticsearch', 'database', None,
     {'X-Elastic-Product': ['Elasticsearch']}, {'X-Elastic-Product': ['OpenSearch']}),
    ('OpenSearch', 'database', '3.5.0',
     {'X-OpenSearch-Version': ['OpenSearch/3.5.0 (opensearch)']},
     {'X-OpenSearch-Version': ['OpenSearch/3.5.0 (elasticsearch)']}),
    ('PostgREST', 'api_gateway', '11.0.1',
     {'Server': ['postgrest/11.0.1']}, {'Server': ['other-postgrest/11.0.1']}),
)


def analyze(headers, evidence=(), source='http', role='primary'):
    artifact = SimpleNamespace(headers=headers, header_evidence=evidence,
                               source=source, role=role, protocol_version=None,
                               status=200, mime='text/html')
    observations = []
    HeaderAnalyzer().analyze(artifact, lambda *row: observations.append(row))
    return observations


class HeaderFingerprints(unittest.TestCase):
    def test_alt_svc_identifies_a_documented_advertisement(self):
        for value in (
            'h3=":443"',
            'h2=":443"; ext="value, with commas", h3="alt.example.test:50781"; ma=86400',
            'h3="[2001:db8::1]:443"; ma="600"; persist=1',
        ):
            with self.subTest(value=value):
                self.assertEqual(match_header_signatures({'Alt-Svc': [value]}), (
                    ('HTTP/3 (advertised)', None, 'unsure', 'HTTP/3 advertised by Alt-Svc', 'protocol'),
                ))

    def test_alt_svc_rejects_draft_withdrawn_and_malformed_alternatives(self):
        for values in (
            ['h2=":443", h3-29=":443"; ma=60'], ['H3=":443"'], ['clear'],
            ['h3=":443"', 'clear'], ['h3=":443"; ma="000"'], ['h3=":443"; ma=unknown'],
            ['h3=":0"'], ['h3=":65536"'], ['h3="[:]:443"'], ['h3="private/path:443"'],
            ['h3=":443"; broken'], ['h3=":443"; ext="' + 'a' * 1024 + '"'],
            ['h2=":443"; ext="private, h3=\\\":443\\\""'],
        ):
            with self.subTest(values=values):
                self.assertEqual(match_header_signatures({'Alt-Svc': values}), ())

    def test_advertisement_and_negotiation_have_independent_provenance(self):
        url = 'https://example.test/'
        endpoint = ServiceEndpoint(AssetRecord(1, url, 'url'), url)
        analyzer = HeaderAnalyzer()
        with tempfile.TemporaryDirectory() as directory:
            store = ArtifactStore(directory, header_observer=match_header_signatures)
            catalog = SourceNotesCatalog()
            for version in ('HTTP/2', 'HTTP/3'):
                with self.subTest(version=version):
                    artifact = store.save(endpoint, url, 200, {'Alt-Svc': ['h3="private.example.test:443"']},
                                          'text/html', b'<!doctype html>', 0, source='har',
                                          protocol_version=version)
                    observed = []
                    analyzer.analyze(artifact, lambda *row: observed.append(row))
                    self.assertEqual([(row[0], row[2], catalog.resolve(row[3])['id']) for row in observed], [
                        ('HTTP/3 (advertised)', 'unsure', 'http3_advertised'),
                        (version, 'likely', 'http_protocol'),
                    ])
            inventory = [json.loads(line) for line in (Path(directory) / 'inventory.jsonl').read_text().splitlines()]
            self.assertTrue(all('alt-svc' not in row['headers'] for row in inventory))

    def test_aws_request_id_does_not_broaden_cloudfront_evidence(self):
        evidence = match_header_signatures({
            'X-Amz-Request-Id': ['SYNTHETIC000001'],
            'X-Amz-Cf-Id': ['SyntheticExampleOnly_CloudFront_001='],
        })
        self.assertEqual(evidence, (
            ('Amazon CloudFront', None, 'likely', 'HTTP response header: X-Amz-Cf-Id', 'cdn'),
        ))

    def test_analyzer_consumes_sanitized_header_evidence(self):
        evidence = ('Cloudflare', None, 'likely', 'HTTP response header: CF-Ray', 'cdn')
        self.assertEqual(analyze({'server': ['nginx/1.26.2']}, (evidence,), source='har'), [
            ('nginx', '1.26.2', 'likely', 'HTTP server', 'web_server'), evidence,
        ])

    def test_catalog_matches_documented_headers_and_rejects_nearby_signals(self):
        for name, category, version, positive, negative in CASES:
            with self.subTest(name=name, headers=positive):
                found = match_header_signatures(positive)
                self.assertEqual(len(found), 1)
                technology, observed_version, confidence, source, observed_category = found[0]
                self.assertEqual((technology, observed_version, confidence, observed_category),
                                 (name, version, 'likely', category))
                self.assertTrue(source.startswith('HTTP response header: '))
                self.assertEqual(match_header_signatures(negative), ())

    def test_catalog_discards_unsafe_or_unrelated_values(self):
        self.assertEqual(match_header_signatures({
            'X-Cache': ['HIT'], 'X-Cache-Hits': ['2'], 'X-Served-By': ['app-01'],
            'X-Request-ID': ['request-xyz'], 'X-Goog-IAP-JWT-Assertion': ['private-jwt'],
            'cf_ray': ['8a1b2c3d4e5f6078-SJC'], 'CF-Ray': ['x' * 10000],
            'x-okta-request-id': ['goodID1234\r\nX-Other: private', None],
        }), ())

    def test_catalog_preserves_distinct_versions_without_duplicate_rows(self):
        found = match_header_signatures({'X-Jenkins': ['\t 2.479.3 ', '2.479.3', '2.480']})
        self.assertEqual([row[1] for row in found], ['2.479.3', '2.480'])

    def test_catalog_reports_safe_label_for_surrogate_request_identifier(self):
        request_id = 'REQ_PRIVATE_01ABCD'
        found = match_header_signatures({'X-Nf-Request-Id': [request_id]})
        self.assertEqual(found, (('Netlify', None, 'likely', 'HTTP response header: X-Nf-Request-ID',
                                  'cloud_platform'),))

    def test_documented_banners_replace_legacy_name_and_version(self):
        headers = {'server': ['Apache-Coyote/1.1', 'nginx/1.26.2', 'awselb/2.0'],
                   'x-powered-by': ['Phusion Passenger 5.0.13']}
        observations = analyze(headers, match_header_signatures(headers))
        names = {(row[0], row[1]) for row in observations}
        self.assertEqual(names, {('Apache Tomcat', None), ('nginx', '1.26.2'),
                                 ('AWS Application Load Balancer', None), ('Phusion Passenger', '5.0.13')})

    def test_new_header_evidence_is_limited_to_primary_http_and_har(self):
        evidence = (('Cloudflare', None, 'likely', 'HTTP response header: CF-Ray', 'cdn'),)
        self.assertEqual(analyze({}, evidence, role='dependency'), [])
        self.assertEqual(analyze({}, evidence, source='tls'), [])
