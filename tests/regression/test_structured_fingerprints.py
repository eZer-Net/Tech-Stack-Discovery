import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from techfingerprint.app.cli import main
from techfingerprint.services.analysis.aggregator import canonical_name
from techfingerprint.services.analysis.registry import AnalyzerRegistry


STRUCTURED = (
    ('OpenAPI', '3.1.0', 'api', 'application/json', 'api.json',
     {'openapi': '3.1.0', 'info': {'title': 'Test', 'version': '9.9.9'}, 'paths': {}},
     {'openapi': '3.1.0', 'version': '9.9.9'}),
    ('OpenAPI', '2.0', 'api', 'application/json', 'swagger.json',
     {'swagger': '2.0', 'info': {'title': 'Test', 'version': '9.9.9'}, 'paths': {}},
     {'swagger': '2.0', 'info': {'title': 'Test', 'version': '9.9.9'}}),
    ('JSON:API', '1.1', 'api', 'application/vnd.api+json', 'data.json',
     {'jsonapi': {'version': '1.1'}, 'data': []},
     {'jsonapi': {'version': '1.1'}, 'message': 'just a reference'}),
    ('OpenID Connect', None, 'identity', 'application/json', 'openid-configuration',
     {'issuer': 'https://identity.test', 'authorization_endpoint': 'https://identity.test/auth',
      'jwks_uri': 'https://identity.test/keys', 'subject_types_supported': ['public'],
      'id_token_signing_alg_values_supported': ['RS256']},
     {'issuer': 'https://identity.test', 'authorization_endpoint': 'https://identity.test/auth',
      'jwks_uri': 'https://identity.test/keys'}),
    ('Web App Manifest', None, 'web_standard', 'application/manifest+json', 'app.webmanifest',
     {'name': 'Test', 'start_url': '/app', 'display': 'standalone'},
     {'name': 'Test', 'version': '7.0.0'}),
    ('Kubernetes', None, 'orchestration', 'application/json', 'deployment.json',
     {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': 'app'},
      'spec': {'selector': {'matchLabels': {'app': 'test'}},
               'template': {'spec': {'containers': [{'name': 'app'}]}}}},
     {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'spec': {}}),
    ('CycloneDX', '1.6', 'software_inventory', 'application/json', 'bom.json',
     {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 7, 'components': []},
     {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 'seven'}),
    ('SOAP', '1.2', 'api', 'application/soap+xml', 'service.xml',
     '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>',
     '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><Body/></s:Envelope>'),
    ('SOAP', '1.1', 'api', 'text/xml', 'service.xml',
     '<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/"><Body/></Envelope>',
     '<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/"><Header/></Envelope>'),
    ('SPDX', '2.3', 'software_inventory', 'application/spdx+json', 'sbom.json',
     {'spdxVersion': 'SPDX-2.3', 'SPDXID': 'SPDXRef-DOCUMENT', 'dataLicense': 'CC0-1.0',
      'documentNamespace': 'https://example.test/sbom'},
     {'spdxVersion': 'SPDX-2.3', 'SPDXID': 'SPDXRef-Package', 'dataLicense': 'CC0-1.0'}),
    ('OCI Image Manifest', None, 'container', 'application/vnd.oci.image.manifest.v1+json', 'manifest.json',
     {'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
      'config': {'mediaType': 'application/vnd.oci.image.config.v1+json', 'digest': 'sha256:' + 'a' * 64,
                 'size': 32}, 'layers': []},
     {'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'config': {}, 'layers': []}),
    ('SAML', '2.0', 'identity', 'application/samlmetadata+xml', 'federation.xml',
     '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://example.test">'
     '<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>'
     '</EntityDescriptor>',
     '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://example.test">'
     '<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol"/>'
     '</EntityDescriptor>'),
    ('AsyncAPI', '3.0.0', 'api', 'application/json', 'asyncapi.json',
     {'asyncapi': '3.0.0', 'info': {'title': 'Events', 'version': '2.1.0'}, 'channels': {'events': {}}},
     {'asyncapi': '3.0.0', 'info': {'title': 'Events', 'version': '2.1.0'}, 'channels': []}),
    ('OAuth 2.0', '2.0', 'identity', 'application/json', '.well-known/oauth-authorization-server/tenant',
     {'issuer': 'https://example.test/tenant', 'authorization_endpoint': 'https://example.test/authorize',
      'token_endpoint': 'https://example.test/token', 'response_types_supported': ['code']},
     {'issuer': 'https://unrelated.test/tenant', 'authorization_endpoint': 'https://example.test/authorize',
      'token_endpoint': 'https://example.test/token', 'response_types_supported': ['code']}),
    ('JSON Feed', '1.1', 'web_standard', 'application/feed+json', 'feed.json',
     {'version': 'https://jsonfeed.org/version/1.1', 'title': 'Updates',
      'items': [{'id': 'post', 'content_text': 'Update'}]},
     {'version': 'https://jsonfeed.org/version/1.1', 'title': 'Updates', 'items': [{'id': 'post'}]}),
    ('Atom', '1.0', 'web_standard', 'application/atom+xml', 'feed.atom',
     '<feed xmlns="http://www.w3.org/2005/Atom"><title>Updates</title>'
     '<id>urn:example:updates</id><updated>2026-01-01T00:00:00Z</updated></feed>',
     '<feed xmlns="http://www.w3.org/2005/Atom"><title>Updates</title></feed>'),
    ('RSS', '2.0', 'web_standard', 'application/rss+xml', 'feed.xml',
     '<rss version="2.0"><channel><title>Updates</title><link>https://example.test/</link>'
     '<description>Service updates</description></channel></rss>',
     '<rss version="2.0"><channel><title>Updates</title></channel></rss>'),
    ('npm', None, 'package_manager', 'application/json', 'package-lock.json',
     {'name': 'app', 'lockfileVersion': 3, 'packages': {'': {'dependencies': {'vite': '^5'}},
                                                     'node_modules/vite': {'version': '5.4.2'}}},
     {'name': 'app', 'lockfileVersion': 3, 'packages': []}),
    ('Composer', None, 'package_manager', 'application/json', 'composer.lock',
     {'content-hash': 'a' * 32, 'packages': [], 'packages-dev': []},
     {'content-hash': 'a' * 32, 'packages': {}, 'packages-dev': []}),
)


class StructuredFingerprints(unittest.TestCase):
    def analyze(self, mime, filename, body, *, role='primary', status=200, complete=True, source='har'):
        raw = body if isinstance(body, str) else json.dumps(body)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(raw, encoding='utf-8')
            artifact = SimpleNamespace(path=path, text=lambda: raw, mime=mime, status=status,
                                       url='https://example.test/' + filename, complete=complete,
                                       role=role, source=source, headers={}, security={},
                                       protocol_version=None)
            findings = []
            for analyzer in AnalyzerRegistry().generic:
                if analyzer.supports(artifact):
                    analyzer.analyze(artifact, lambda *row: findings.append(row))
            return findings

    def test_each_rule_has_positive_and_negative_examples(self):
        for name, version, category, mime, filename, positive, negative in STRUCTURED:
            with self.subTest(name=name, version=version):
                positive_rows = self.analyze(mime, filename, positive)
                self.assertIn((name, version, 'likely', category),
                              [(n, v, c, g) for n, v, c, _, g in positive_rows])
                self.assertNotIn(name, {r[0] for r in self.analyze(mime, filename, negative)})

    def test_lockfile_uses_exact_direct_version_only(self):
        body = STRUCTURED[-2][-2]
        body = json.loads(json.dumps(body))
        body['packages']['node_modules/transitive'] = {'version': '2.0.0'}
        rows = self.analyze('application/json', 'package-lock.json', body)
        self.assertIn(('Vite', '5.4.2'), [(canonical_name(n), v) for n, v, *_ in rows])
        self.assertNotIn('transitive', {r[0] for r in rows})
        body['packages']['node_modules/vite']['version'] = '5.4.2-rc.1+build.12'
        rows = self.analyze('application/json', 'package-lock.json', body)
        self.assertIn(('Vite', '5.4.2-rc.1+build.12'),
                      [(canonical_name(n), v) for n, v, *_ in rows])

    def test_structured_format_requires_complete_successful_primary_artifact(self):
        name, _, _, mime, filename, positive, _ = STRUCTURED[0]
        for options in ({'status': 404}, {'complete': False}, {'role': 'dependency'}):
            with self.subTest(options=options):
                self.assertNotIn(name, {r[0] for r in self.analyze(mime, filename, positive, **options)})

    def test_oauth_metadata_with_invalid_issuer_port_leaves_other_analysis_available(self):
        body = {'issuer': 'https://example.test:bogus/tenant',
                'authorization_endpoint': 'https://example.test/authorize',
                'token_endpoint': 'https://example.test/token', 'response_types_supported': ['code']}
        rows = self.analyze('application/json', '.well-known/oauth-authorization-server/tenant', body)
        self.assertNotIn('OAuth 2.0', {row[0] for row in rows})

    def test_har_exports_version_classification_and_real_artifact_location(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mime, filename, example, _ = STRUCTURED[0][3:]
            url = f'https://example.test/{filename}'
            capture = root / 'capture.har'
            capture.write_text(json.dumps({'log': {'entries': [
                {'request': {'url': url + '?token=private'},
                 'response': {'status': 200, 'headers': [],
                              'content': {'mimeType': mime, 'text': json.dumps(example)}}},
            ]}}), encoding='utf-8')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(['--har', str(capture), '--har-origin', 'https://example.test',
                                       '--results-dir', directory]), 0)
            report, = root.glob('*/technologies.json')
            row, = json.loads(report.read_text())['technologies']
            self.assertEqual((row['name'], row['version'], row['confidence']), ('OpenAPI', '3.1.0', 'likely'))
            self.assertEqual(row['source'].splitlines()[0], f'Where detected: {url}')
            self.assertIn('Detected by: Tech-Stack-Discovery (Structured Artifact Analyzer)', row['source'])
            self.assertIn('Detection method: OpenAPI document', row['source'])
            self.assertNotIn('private', row['source'])
            evidence, = (report.parent / 'logs/evidence/evidence.jsonl').read_text().splitlines()
            self.assertEqual(json.loads(evidence)['category'], 'api')

    def test_har_projects_header_evidence_without_recording_raw_value(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            signal = 'abcdef9876543210-FRA'
            capture = root / 'capture.har'
            capture.write_text(json.dumps({'log': {'entries': [
                {'request': {'url': 'https://example.test/'},
                 'response': {'status': 200, 'headers': [{'name': 'CF-Ray', 'value': signal}],
                              'content': {'mimeType': 'text/html', 'text': '<p>Example</p>'}}},
            ]}}), encoding='utf-8')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(['--har', str(capture), '--har-origin', 'https://example.test',
                                       '--results-dir', directory]), 0)
            report, = root.glob('*/technologies.json')
            row = next(r for r in json.loads(report.read_text())['technologies'] if r['name'] == 'Cloudflare')
            self.assertIn('Detection method: CF-Ray', row['source'])
            for relative in ('logs/artifacts/inventory.jsonl', 'logs/evidence/evidence.jsonl'):
                self.assertNotIn(signal, (report.parent / relative).read_text())

    def test_exact_release_suffix_survives_both_asset_analyzers(self):
        mime = 'text/css'
        banner = '/*! Bootstrap v5.3.0-alpha3+metadata (https://getbootstrap.com/) */'
        rows = [row for row in self.analyze(mime, 'bootstrap.css', banner) if row[0] == 'Bootstrap']
        self.assertGreaterEqual(len(rows), 2)
        self.assertEqual({row[1] for row in rows}, {'5.3.0-alpha3+metadata'})

    def test_oversized_exact_version_is_preserved_in_evidence_without_export_truncation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            version = '19.1.2+' + 'a' * 77
            capture = root / 'capture.har'
            capture.write_text(json.dumps({'log': {'entries': [
                {'request': {'url': 'https://example.test/'},
                 'response': {'status': 200, 'headers': [],
                              'content': {'mimeType': 'text/html', 'text':
                                  f'<app-root ng-version="{version}" _nghost-ng-c1></app-root>'}}},
            ]}}), encoding='utf-8')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(['--har', str(capture), '--har-origin', 'https://example.test',
                                       '--results-dir', directory]), 0)
            report, = root.glob('*/technologies.json')
            row, = json.loads(report.read_text())['technologies']
            self.assertEqual(row['name'], 'Angular')
            self.assertNotIn('version', row)
            evidence, = (report.parent / 'logs/evidence/evidence.jsonl').read_text().splitlines()
            self.assertEqual(json.loads(evidence)['version'], version)

    def test_embedded_sourcemap_contents_supply_a_css_banner(self):
        rows = self.analyze('application/vnd.techstack.source+css', 'bundle.js.map',
                            '/*! tailwindcss v4.1.17 | MIT License | https://tailwindcss.com */',
                            source='source-map-embedded', role='dependency')
        self.assertIn(('Tailwind CSS', '4.1.17'), [(name, version) for name, version, *_ in rows])

    def test_malformed_numeric_html_reference_does_not_abort_analysis(self):
        rows = self.analyze('text/html', 'page.html',
                            '<div x-data="{}" x-show="ready"></div>&#' + '9' * 5000 + ';<p>Tail</p>')
        self.assertIn('Alpine.js', {row[0] for row in rows})
