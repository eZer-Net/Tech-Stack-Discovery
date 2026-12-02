import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from techfingerprint.app.cli import main


ORIGIN = 'https://example.test'
MANIFEST = json.dumps({'name': 'Fixture', 'start_url': '/', 'display': 'standalone'})


def _entry(path, mime, body, status=200):
    return {'request': {'url': ORIGIN + path},
            'response': {'status': status, 'headers': [],
                         'content': {'mimeType': mime, 'text': body}}}


class LinkedWebManifestTests(unittest.TestCase):
    def _analyze(self, entries):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture = root / 'capture.har'
            capture.write_text(json.dumps({'log': {'entries': entries}}), encoding='utf-8')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(['--har', str(capture), '--har-origin', ORIGIN,
                                       '--results-dir', directory]), 0)
            report, = root.glob('*/technologies.json')
            run = json.loads((report.parent / 'logs/run.json').read_text())
            self.assertEqual(run['networkRequests'], 0)
            journal = report.parent / 'logs/evidence/evidence.jsonl'
            evidence = [json.loads(line) for line in journal.read_text().splitlines()] if journal.exists() else []
            return json.loads(report.read_text())['technologies'], evidence

    def test_references_are_observed_after_json_regardless_of_capture_order(self):
        rows, evidence = self._analyze([
            _entry('/app/config?variant=linked&token=private', 'application/json', MANIFEST),
            _entry('/index', 'text/html',
                   '<base href="/app/"><link rel="MANIFEST" href="config?variant=linked&amp;token=private">'),
        ])
        self.assertIn('Web App Manifest', {row['name'] for row in rows})
        found, = [row for row in rows if row['name'] == 'Web App Manifest']
        self.assertEqual(found['confidence'], 'likely')
        self.assertNotIn('version', found)
        self.assertEqual(found['source'].splitlines(), [
            f'Where detected: {ORIGIN}/app/config',
            'Detected by: Tech-Stack-Discovery (Structured Artifact Analyzer)',
            'Detection method: HTML rel=manifest link and matching JSON members',
        ])
        observation, = [row for row in evidence if row['name'] == 'Web App Manifest']
        self.assertEqual(observation['category'], 'web_standard')
        self.assertNotIn('private', json.dumps(observation))
        self.assertNotIn('PWA', {row['name'] for row in rows})

    def test_link_and_successful_matching_json_members_are_required(self):
        link = '<link rel="manifest" href="/app/config?variant=linked">'
        capture = _entry('/app/config?variant=linked', 'application/json', MANIFEST)
        cases = {
            'uncaptured': [_entry('/', 'text/html', link)],
            'unlinked': [_entry('/', 'text/html', '<link rel="alternate" href="/app/config?variant=linked">'), capture],
            'inert link': [_entry('/', 'text/html', '<template>' + link + '</template>'), capture],
            'foreign link': [_entry('/', 'text/html', '<svg>' + link + '</svg>'), capture],
            'unicode separator': [_entry('/', 'text/html', link.replace('manifest', 'test&nbsp;manifest')),
                                  capture],
            'failed page': [_entry('/', 'text/html', link, 404), capture],
            'unmatched query': [_entry('/', 'text/html', link),
                                _entry('/app/config?variant=other', 'application/json', MANIFEST)],
            'unmatched origin': [_entry('/', 'text/html', '<base href="https://other.test/">' +
                                        '<link rel="manifest" href="app/config?variant=linked">'), capture],
            'fallback html': [_entry('/', 'text/html', link),
                              _entry('/app/config?variant=linked', 'text/html', '<p>Fallback</p>')],
            'unrelated json': [_entry('/', 'text/html', link),
                               _entry('/app/config?variant=linked', 'application/json',
                                      '{"name":"Settings","version":"1","icons":[1]}')],
        }
        for label, entries in cases.items():
            with self.subTest(label=label):
                rows, _ = self._analyze(entries)
                self.assertNotIn('Web App Manifest', {row['name'] for row in rows})

    def test_independent_media_and_document_link_evidence_is_preserved(self):
        rows, evidence = self._analyze([
            _entry('/', 'text/html', '<link rel="manifest" href="/settings">'),
            _entry('/settings', 'application/manifest+json', MANIFEST),
        ])
        self.assertEqual(sum(row['name'] == 'Web App Manifest' for row in rows), 1)
        sources = [row['source'] for row in evidence if row['name'] == 'Web App Manifest']
        self.assertCountEqual(sources, [
            'Structured artifact: Web App Manifest media type or extension and JSON members',
            'Structured artifact: HTML rel=manifest link and matching JSON members',
        ])

    def test_source_map_correlates_saved_bundle_and_correct_query_variant(self):
        body = '{"version":3,"sources":["src.ts"],"names":[],"mappings":"AAAA"}'
        for suffix, expected in (('?v=linked', 'referenced by a saved'),
                                 ('?v=other', 'sources, names and encoded mappings')):
            with self.subTest(suffix=suffix):
                rows, evidence = self._analyze([
                    _entry('/app.js.map?v=linked', 'application/octet-stream', body),
                    _entry('/app.js', 'application/javascript', 'const a=1;\n//# sourceMappingURL=app.js.map' + suffix),
                ])
                found, = [row for row in rows if row['name'] == 'Source Map']
                self.assertEqual(found['version'], '3')
                self.assertIn(expected, found['source'].splitlines()[2])
                observation, = [row for row in evidence if row['name'] == 'Source Map']
                self.assertEqual(observation['artifact_id'], 'artifact-000001')

    def test_source_map_requires_a_compatible_document(self):
        for body in ('{"version":3}', '{"version":3,"sources":[{}],"names":[],"mappings":"AAAA"}',
                     '{"version":"3","sources":[],"names":[],"mappings":"AAAA"}',
                     '{"version":3,"sources":[],"names":[],"mappings":"not a mapping!"}'):
            with self.subTest(body=body):
                rows, _ = self._analyze([_entry('/app.js.map', 'application/json', body)])
                self.assertNotIn('Source Map', {row['name'] for row in rows})

    def test_source_mapping_url_in_a_script_string_is_not_composite_evidence(self):
        body = '{"version":3,"sources":["src.ts"],"names":[],"mappings":"AAAA"}'
        rows, _ = self._analyze([
            _entry('/app.js.map', 'application/json', body),
            _entry('/app.js', 'application/javascript', 'const s = "//# sourceMappingURL=app.js.map ";'),
        ])
        found, = [row for row in rows if row['name'] == 'Source Map']
        self.assertIn('sources, names and encoded mappings', found['source'])

    def test_map_suffix_does_not_hide_other_json_formats(self):
        body = '{"openapi":"3.1.0","info":{"title":"API","version":"2"},"paths":{}}'
        rows, _ = self._analyze([_entry('/schema.map', 'application/json', body)])
        self.assertIn('OpenAPI', {row['name'] for row in rows})
