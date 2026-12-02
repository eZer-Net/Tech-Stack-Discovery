import unittest

from techfingerprint.services.analysis.aggregator import EvidenceAggregator, describe_finding
from techfingerprint.services.analysis.evidence import Evidence
from techfingerprint.services.reporting.final_report import validate_technology_report


class FinalReportTests(unittest.TestCase):
    def test_accepts_contract(self):
        errors = validate_technology_report({
            "technologies": [{
                "name": "nginx",
                "version": "1.24.0",
                "confidence": "certain",
                "source": "HTTP headers",
                "bindToAsset": {"type": "subdomain", "value": "app.example.com"},
            }]
        })
        self.assertEqual(errors, [])

    def test_dashboard_boundaries(self):
        valid = {"name": "X" * 160, "version": "1" * 80, "position": 0,
                 "bindToAsset": {"type": "ip", "value": "192.0.2.1"},
                 "bindToPort": {"port": 443, "protocol": "tcp"}}
        self.assertEqual(validate_technology_report({"technologies": [valid]}), [])
        for invalid in ({"version": None}, {"name": "X" * 161}, {"position": -1},
                        {"bindToPort": {"port": 65536, "protocol": "tcp"}}, {"confidence": None}):
            self.assertTrue(validate_technology_report({"technologies": [dict(valid, **invalid)]}))
        self.assertTrue(validate_technology_report({"technologies": [valid] * 1001}))

    def test_rejects_old_confidence_value(self):
        errors = validate_technology_report({"technologies": [{"name": "React", "confidence": "probable"}]})
        self.assertTrue(errors)

    def test_accepts_human_source(self):
        row = {"name": "nginx", "source": "HTTP response headers at https://example.test/: Name and version declared in the HTTP Server response header"}
        self.assertEqual(validate_technology_report({"technologies": [row]}), [])

    def test_findings_field_is_not_part_of_the_contract(self):
        # The report no longer emits a `findings` array; unknown extra fields
        # are ignored by the validator, as before.
        self.assertEqual(validate_technology_report({"technologies": [{"name": "React"}]}), [])


class EvidenceAggregatorTests(unittest.TestCase):
    @staticmethod
    def _evidence(source, artifact_id=None, name='jQuery'):
        return Evidence(1, 'url', 'https://example.test/', None, 'tcp', name, '1.0', 'likely', 'library', source, artifact_id)

    @staticmethod
    def _row(aid, url, mime='text/html', **extra):
        return dict(id=aid, url=url, contentType=mime, assetId=1,
                    serviceId='svc', source='http', role='primary', **extra)

    def test_catalog_maps_all_current_detection_sources(self):
        from techfingerprint.services.analysis.source_notes import SourceNotesCatalog
        catalog = SourceNotesCatalog()
        samples = ['Catalog signature: meta generator', 'Catalog implication: sample',
                   'Recog catalog signature: title document',
                   'Wappalyzer catalog signature: header server',
                   'WhatWeb catalog signature: script assets.example.test/sdk.js',
                   'Package artifact digest: SHA-256 of a known file', 'HTTP/3 advertised by Alt-Svc',
                   'HTTP response header: documented marker',
                   'Structured artifact: document structure', 'Package lockfile: resolved dependency',
                   'HTML directive signature: named attribute', 'Official script reference: known host',
                   'Local asset banner: version banner', 'Local asset code: documented loader',
                   'Documented cookie-name signature: cookie name', 'Negotiated WebSocket subprotocol: mqtt',
                   'HTTP server', 'HTTP x-powered-by', 'HTTP custom',
                   'Observed HTTP protocol', 'Negotiated TLS protocol',
                   'WebSocket handshake or captured message', 'Cookie name Set-Cookie: awsauth',
                   'HAR response cookie signature: HAR response.cookies name csrftoken',
                   'CSRF form field: csrfmiddlewaretoken [artifact-000002]',
                   'Local version signature', 'Local content signature',
                   'Characteristic CMS reference in content', 'Local CMS version and characteristic reference',
                   'Local CMS component reference', 'HTML generator metadata',
                   'Declared package dependency (not runtime proof)', 'Retire.js local library identification',
                   'Syft local package inventory', 'Observed 12/20 HTTP responses.', 'Offline HAR: headers',
                   'Nmap service observation', 'Imported port observation',
                   'Inferred from a detected framework dependency']
        self.assertEqual({catalog.resolve(s)['id'] for s in samples}, {r['id'] for r in catalog.rules})
        self.assertEqual(describe_finding('Linked dependency: Local version signature'),
                         describe_finding('Local version signature'))
        self.assertEqual(catalog.resolve('future-tool raw SECRET')['id'], 'unknown')

    def test_imported_catalog_notes_attribute_execution_to_the_local_engine(self):
        samples = {
            'Recog catalog signature: server_component Apache mod_wsgi':
                ('Rapid7 Recog 3.1.37', 'server_component Apache mod_wsgi'),
            'Wappalyzer catalog signature: header server':
                ('local Wappalyzer import', 'header server'),
            'WhatWeb catalog signature: script assets.example.test/sdk.js':
                ('local WhatWeb import', 'script assets.example.test/sdk.js'),
        }
        for reason, (origin, predicate) in samples.items():
            with self.subTest(origin=origin):
                result, _ = EvidenceAggregator().aggregate(
                    [self._evidence(reason, 'page', 'Widget')],
                    inventory=[self._row('page', 'https://example.test/')])
                self.assertEqual(result[0]['source'].splitlines()[0:2], [
                    'Where detected: https://example.test/',
                    f'Detected by: Tech-Stack-Discovery (Fingerprint Catalog, {origin})'])
                self.assertEqual(len(result[0]['source'].splitlines()), 3)
                self.assertIn(predicate, result[0]['source'].splitlines()[2])

    def test_many_observations_use_only_three_lines(self):
        inventory = [self._row(str(i), f'https://example.test/page{i}') for i in range(70)]
        result, _ = EvidenceAggregator().aggregate([
            self._evidence('Observed HTTP protocol', str(i), 'HTTP/2') for i in range(70)], inventory=inventory)
        source = result[0]['source']
        self.assertEqual(source.splitlines(), ['Where detected: https://example.test/page0',
            'Detected by: Tech-Stack-Discovery (Header Analyzer)',
            'Detection method: HTTP protocol version observed in the response'])
        self.assertNotIn(' || ', source)

    def test_dependency_chain_returns_document_not_file(self):
        inventory = [self._row('page', 'https://example.test/home?token=secret'),
                     self._row('js', 'https://cdn.example.test/main.js', 'application/javascript', discoveredFrom='page'),
                     self._row('chunk', 'https://cdn.example.test/chunk.js', 'application/javascript', discoveredFrom='js')]
        result, _ = EvidenceAggregator().aggregate([self._evidence('Linked dependency: Local version signature', 'chunk')], inventory=inventory)
        self.assertEqual(result[0]['source'].splitlines(), [
            'Where detected: https://example.test/home',
            'Detected by: Tech-Stack-Discovery (Static Analyzer)',
            'Detection method: Library name and version signature in JavaScript code (resource linked from the page)'])

    def test_unlinked_js_and_unknown_reason_do_not_fabricate_page(self):
        result, _ = EvidenceAggregator().aggregate([self._evidence('unknown raw SECRET', 'js')], inventory=[self._row('js', 'https://example.test/file.js', 'application/javascript')])
        source = result[0]['source']
        self.assertIn('Where detected: Not available', source)
        self.assertIn('Detected by: Unmapped detector', source)
        self.assertNotIn('SECRET', source)
        self.assertNotIn('.js', source)

    def test_har_explicit_reference_and_service_isolation(self):
        page = self._row('page', 'https://example.test/home')
        js = self._row('js', 'https://example.test/file.js', 'application/javascript')
        js['source'] = 'har'
        ref = dict(serviceId='svc', sourceArtifact='page', url=js['url'], kind='script', decision='offline-observation')
        evidence = [self._evidence('Retire.js local library identification', 'js')]
        result, _ = EvidenceAggregator().aggregate(evidence, inventory=[page, js], references=[ref])
        self.assertIn('Where detected: https://example.test/home', result[0]['source'])
        page['serviceId'] = 'other'
        result, _ = EvidenceAggregator().aggregate(evidence, inventory=[page, js], references=[ref])
        self.assertIn('Where detected: Not available', result[0]['source'])

    def test_oversized_url_preserves_all_labels(self):
        result, _ = EvidenceAggregator().aggregate([self._evidence('HTTP server', 'page')], inventory=[self._row('page', 'https://example.test/' + 'a' * 1500)])
        source = result[0]['source']
        self.assertEqual(len(source.splitlines()), 3)
        self.assertLessEqual(len(source), 1000)
        self.assertIn('URL exceeds report limit', source)

    def test_service_without_web_url(self):
        e = Evidence(1, 'ip', '2001:db8::1', 22, 'tcp', 'OpenSSH', None, 'likely', 'infrastructure', 'Nmap service observation')
        result, _ = EvidenceAggregator().aggregate([e])
        self.assertIn('Where detected: [2001:db8::1]:22/tcp\nDetected by: Nmap', result[0]['source'])
        self.assertEqual(result[0]['bindToPort'], {'port': 22, 'protocol': 'tcp'})

    def test_unknown_or_conflicting_version_omits_the_key(self):
        unknown = Evidence(1, 'url', 'https://example.test/', None, 'tcp', 'nginx', None, 'likely', 'web_server', 'HTTP server')
        result, _ = EvidenceAggregator().aggregate([unknown])
        self.assertNotIn('version', result[0])
        conflicting = [
            Evidence(1, 'ip', '192.0.2.1', 80, 'tcp', 'nginx', '1.0', 'likely', 'web_server', 'HTTP server'),
            Evidence(1, 'ip', '192.0.2.1', 80, 'tcp', 'nginx', '2.0', 'likely', 'web_server', 'HTTP server'),
        ]
        result2, _ = EvidenceAggregator().aggregate(conflicting)
        self.assertNotIn('version', result2[0])
        known = Evidence(1, 'url', 'https://example.test/', None, 'tcp', 'nginx', '1.24.0', 'likely', 'web_server', 'HTTP server')
        result3, _ = EvidenceAggregator().aggregate([known])
        self.assertEqual(result3[0].get('version'), '1.24.0')

    def test_web_security_summary_is_mapped_not_copied(self):
        e = self._evidence('Observed 1120/1420 HTTP responses. ' + 'x' * 900)
        result, _ = EvidenceAggregator().aggregate([e])
        self.assertEqual(len(result[0]['source'].splitlines()), 3)
        self.assertNotIn('x' * 100, result[0]['source'])



    def test_deduplicates_aliases_and_non_ip_endpoint_evidence(self):
        content = self._evidence('Local version signature', 'js', 'React.js')
        manifest = self._evidence('Declared package dependency', 'manifest', 'React')
        from dataclasses import replace
        rows, _ = EvidenceAggregator().aggregate([
            replace(content, port=443, service_id='web'),
            replace(manifest, port=8443, service_id='other', version='2.0'),
        ], inventory=[self._row('js', 'https://example.test/file.js', 'application/javascript'),
                      self._row('manifest', 'https://example.test/package.json', 'application/json')])
        row, = rows
        self.assertEqual(row['name'], 'React')
        self.assertNotIn('version', row)
        self.assertNotIn('bindToPort', row)
        self.assertIn('Tech-Stack-Discovery (Static Analyzer)', row['source'])


if __name__ == "__main__":
    unittest.main()
