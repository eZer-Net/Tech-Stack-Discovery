"""Universal technology fingerprint expansion: new signature tables, implied
framework→runtime inference and Dashboard-facing report guarantees."""
import json
import tempfile
import unittest
from dataclasses import asdict, replace
from io import StringIO
from pathlib import Path
from contextlib import redirect_stdout
from unittest.mock import patch
import httpx

from techfingerprint.services.analysis.analyzers import (StaticAnalyzer, LIBRARIES, MARKERS, IMPLICATIONS,
                                               CLIENT_EVIDENCE_NAMES, category)
from techfingerprint.services.analysis.aggregator import canonical_name
from techfingerprint.services.analysis.classifier import classify_technology
from techfingerprint.cli import main
from techfingerprint.infrastructure.configuration.settings import CollectionPolicy
from techfingerprint.services.reporting.final_report import validate_technology_report
from tests.integration.test_unified import rows


def html_response(body, status=200, headers=()):
    return status, [('Content-Type', 'text/html'), *headers], body.encode()


def js_response(body, mime='application/javascript'):
    return 200, [('Content-Type', mime)], body.encode()


def source_map(sources, contents=None):
    doc = {'version': 3, 'sources': sources, 'mappings': 'AAAA'}
    if contents is not None:
        doc['sourcesContent'] = contents
    return json.dumps(doc).encode()


class SignatureTables(unittest.TestCase):

    def test_libraries_accept_single_and_pattern_lists(self):
        """Every LIBRARIES entry is a string or a non-empty list of strings."""
        for name, patterns in LIBRARIES.items():
            self.assertTrue(isinstance(patterns, str) or (isinstance(patterns, list) and patterns),
                            f'{name}: bad pattern table')

    def test_corejs_version_from_bundle_banner(self):
        a = self.artifact('core-js@3.4.1 imports; __core-js_shared__ saved')
        found = {}
        StaticAnalyzer().analyze(a, lambda n, v, c, s, g: found.setdefault(n, (v, c)))
        self.assertEqual(found['core-js'][0], '3.4.1')
        self.assertEqual(found['core-js'][1], 'likely')

    def test_jquery_version_from_hosted_library_url_path(self):
        """The library version is readable from the CDN URL path in the HTML
        (ajax.googleapis.com/ajax/libs/jquery/3.5.1/jquery.min.js)."""
        a = self.artifact('<script src="https://ajax.googleapis.com/ajax/libs/jquery/3.5.1/jquery.min.js"></script>')
        found = {}
        StaticAnalyzer().analyze(a, lambda n, v, c, s, g: found.setdefault(n, (v, c)))
        self.assertEqual(found['jQuery'][0], '3.5.1')
        self.assertIn('Google Hosted Libraries', found)

    def test_analytics_and_cdn_markers(self):
        a = self.artifact('<script src="https://mc.yandex.ru/metrika/watch.js"></script>'
                          '<script src="https://cdn.jsdelivr.net/npm/vue@3/dist/vue.js"></script>'
                          '<img src="https://vk.com/rtrg?p=1">')
        found = set()
        StaticAnalyzer().analyze(a, lambda n, v, c, s, g: found.add(n))
        self.assertTrue({'Yandex.Metrika', 'jsDelivr', 'VK Pixel'} <= found)

    def test_spa_build_and_monitoring_markers(self):
        a = self.artifact('webpackChunk_N_E push; new Swiper(".gallery"); Babel runtime @babel/helpers; '
                          'Sentry.init({}); import Spinner from "spin.js/spin.js"')
        found = set()
        StaticAnalyzer().analyze(a, lambda n, v, c, s, g: found.add(n))
        self.assertTrue({'Next.js', 'Swiper', 'Babel', 'Sentry', 'Spin.js'} <= found)

    def test_open_graph_marker(self):
        a = self.artifact('<meta property="og:title" content="x"><meta property="og:description" content="y">')
        found = set()
        StaticAnalyzer().analyze(a, lambda n, v, c, s, g: found.add(n))
        self.assertIn('Open Graph', found)

    def test_wagtail_is_a_cms_marker(self):
        a = self.artifact('<img src="/media/wagtailimages/cover.2e16d0ba.fill-800x450.jpg" data-wagtail>'
                          '<!-- Wagtail 5.2 -->')
        found = {}
        StaticAnalyzer().analyze(a, lambda n, v, c, s, g: found.setdefault(n, (v, c)))
        self.assertIn('Wagtail', found)
        self.assertEqual(found['Wagtail'][1], 'likely')

    def test_sources_only_octet_stream_map_is_analyzed(self):
        """A .map labeled binary/octet-stream without sourcesContent is still
        analyzed directly (its sources paths carry library markers)."""
        from techfingerprint.services.artifacts.store import Artifact
        from types import SimpleNamespace
        import json as _json
        body = _json.dumps({'version': 3, 'mappings': 'AAAA',
                            'sources': ['node_modules/swiper/swiper-bundle.js',
                                        'node_modules/core-js/modules/es.array.iterator.js']}).encode()
        path = Path(tempfile.mkdtemp()) / 'source-maps' / 'x.map'
        path.parent.mkdir(parents=True); path.write_bytes(body)
        endpoint = SimpleNamespace(asset=SimpleNamespace(id=1, type='url', value='https://example.test/'), key='k', port=None, protocol='tcp')
        a = Artifact('a1', endpoint, 'https://example.test/assets/app.js.map', 'binary/octet-stream', 200,
                     path, 0, {}, True, {}, 'http', None)
        analyzer = StaticAnalyzer()
        self.assertTrue(analyzer.supports(a))
        found = set()
        analyzer.analyze(a, lambda n, v, c, s, g: found.add(n))
        self.assertTrue({'Swiper', 'core-js'} <= found)
        # An HTML catch-all body saved under .map is refused, as in discovery.
        import dataclasses
        a = dataclasses.replace(a, mime='text/html')
        self.assertFalse(analyzer.supports(a))

    @staticmethod
    def artifact(text, mime='text/html', url='https://example.test/'):
        from types import SimpleNamespace
        import tempfile as _tempfile
        path = Path(_tempfile.mkdtemp()) / 'a.bin'
        path.write_bytes(text.encode())
        endpoint = SimpleNamespace(asset=SimpleNamespace(id=1, type='url', value='https://example.test/'), key='k', port=None, protocol='tcp')
        from techfingerprint.services.artifacts.store import Artifact
        return Artifact('a1', endpoint, url, mime, 200, path, 0, {}, True, {}, 'http', None)


class InferenceAndNames(unittest.TestCase):

    def test_implication_tables_are_consistent(self):
        for parent, children in IMPLICATIONS.items():
            self.assertTrue(children, f'{parent}: empty implication list')
            for child in children:
                self.assertNotEqual(casefold(parent), casefold(child))
        self.assertTrue({'Wagtail', 'Django', 'Flask', 'FastAPI'} <= set(IMPLICATIONS))
        self.assertIn('Python', IMPLICATIONS['Django'])
        self.assertIn('Django', IMPLICATIONS['Wagtail'])

    def test_client_evidence_names_cover_dependency_only_markers(self):
        for name in ('Sentry', 'core-js', 'Swiper', 'Spin.js', 'Babel', 'Yandex.Metrika', 'VK Pixel',
                     'Google Hosted Libraries', 'jsDelivr'):
            self.assertIn(name, CLIENT_EVIDENCE_NAMES)

    def test_canonical_names_are_stable(self):
        for raw, canon in {'yandex.metrika': 'Yandex.Metrika', 'vk pixel': 'VK Pixel',
                           'google hosted libraries': 'Google Hosted Libraries', 'jsdelivr': 'jsDelivr',
                           'wagtail': 'Wagtail', 'core-js': 'core-js', 'swiper': 'Swiper',
                           'spin.js': 'Spin.js', 'babel': 'Babel', 'sentry': 'Sentry',
                           'open graph': 'Open Graph'}.items():
            self.assertEqual(canonical_name(raw), canon)

    def test_categories_for_new_signatures(self):
        self.assertEqual(category('Babel'), 'build_tools')
        self.assertEqual(category('webpack'), 'build_tools')
        self.assertEqual(classify_technology('Sentry'), 'analytics')
        self.assertEqual(classify_technology('Yandex.Metrika'), 'analytics')
        self.assertEqual(classify_technology('Wagtail'), 'cms')


def casefold(value):
    return value.casefold()


class EndToEndDetection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root = Path(self.tmp.name)
        self.policy = replace(CollectionPolicy(), pause_seconds=0, read_timeout=2, connect_timeout=2, offline_tools=False, websocket_read_timeout=1)

    def scan_mock(self, responses, *args, policy=None):
        real = httpx.Client
        seen = []
        def reply(req):
            url = str(req.url)
            seen.append(url)
            self.assertIn(url, responses, f'Unexpected request: {url}')
            status, headers, body = responses[url]
            return httpx.Response(status_code=status, headers=headers, content=body)
        with patch('techfingerprint.services.collection.transport.http.httpx.Client',
                   side_effect=lambda *a, **kw: real(*a, transport=httpx.MockTransport(reply), **kw)):
            cfg = self.root/'settings.json'; cfg.write_text(json.dumps(asdict(policy or self.policy)))
            out = self.root/'results'
            before = set(out.iterdir()) if out.exists() else set()
            output = StringIO()
            with redirect_stdout(output):
                code = main([*args, '--config', str(cfg), '--results-dir', str(out), '--skip-tool-check', '--non-interactive'])
            self.assertEqual(code, 0)
            created = set(out.iterdir())-before
            self.assertEqual(len(created), 1)
            return created.pop(), output.getvalue()

    def test_wagtail_implies_django_and_python_as_unsure(self):
        """A Wagtail marker yields Wagtail (likely) plus Django and Python with
        reduced confidence and a dedicated inference method — never presented
        as direct facts."""
        main = 'https://example.test/'
        responses = {
            main: html_response('<meta name="generator" content="Wagtail">'
                                '<img src="/media/wagtailimages/x.jpg" data-wagtail>'
                                '<a href="/about/">about</a>'),
            main + 'about/': html_response('<p>about</p>'),
            main + 'media/wagtailimages/x.jpg': (200, [('Content-Type', 'image/png')], b'\x89PNG fake'),
        }
        folder, text = self.scan_mock(responses, '--asset', main, '--depth', '1')
        tech = {t['name']: t for t in json.loads((folder/'technologies.json').read_text())['technologies']}
        self.assertEqual(tech['Wagtail']['confidence'], 'likely')
        for implied in ('Django', 'Python'):
            self.assertIn(implied, tech)
            self.assertEqual(tech[implied]['confidence'], 'unsure')
            lines = tech[implied]['source'].splitlines()
            self.assertEqual(len(lines), 3)
            self.assertTrue(lines[0].startswith('Where detected: '))
            self.assertEqual(lines[1], 'Detected by: Tech-Stack-Discovery (Technology Signature Analyzer)')
            self.assertEqual(lines[2], 'Detection method: Inferred from a detected framework dependency (indirect evidence, reduced confidence)')
        self.assertEqual(tech['Wagtail']['bindToAsset']['value'], main)
        self.assertEqual(validate_technology_report(json.loads((folder/'technologies.json').read_text())), [])

    def test_django_marker_implies_python(self):
        main = 'https://example.test/'
        responses = {
            main: html_response('<form action="/login/" method="post"><input type="hidden" name="csrfmiddlewaretoken"></form>'),
        }
        folder, text = self.scan_mock(responses, '--asset', main)
        tech = {t['name']: t for t in json.loads((folder/'technologies.json').read_text())['technologies']}
        self.assertIn('Django', tech)
        self.assertEqual(tech['Django']['confidence'], 'likely')
        self.assertIn('Python', tech)
        self.assertEqual(tech['Python']['confidence'], 'unsure')

    def test_direct_detection_not_overwritten_by_inference(self):
        """React detected directly (likely) plus Next.js (implies React) yields
        ONE React row with the direct confidence, and the chain stops there."""
        main = 'https://example.test/'
        responses = {
            main: html_response('<script src="/app.js"></script>'),
            main + 'app.js': js_response('webpackChunk_N_E push; /* React v18.2.0 */'),
        }
        folder, text = self.scan_mock(responses, '--asset', main)
        tech = json.loads((folder/'technologies.json').read_text())['technologies']
        react = [t for t in tech if t['name'] == 'React']
        self.assertEqual(len(react), 1)
        self.assertEqual(react[0]['confidence'], 'likely')
        self.assertEqual(validate_technology_report(json.loads((folder/'technologies.json').read_text())), [])

    def test_dependency_client_evidence_and_version_chain(self):
        """A linked CDN bundle provides client-side library evidence (Sentry,
        core-js version) attributed to the main asset."""
        main = 'https://example.test/'
        cdn = 'https://cdn.example.test/assets/app.js'
        responses = {
            main: html_response(f'<script src="{cdn}"></script>'),
            cdn: js_response('@sentry/browser captured; core-js@3.4.1;'),
        }
        folder, text = self.scan_mock(responses, '--asset', main, '--artifact-depth', '1')
        tech = {t['name']: t for t in json.loads((folder/'technologies.json').read_text())['technologies']}
        self.assertIn('Sentry', tech)
        self.assertEqual(tech['core-js'].get('version'), '3.4.1')
        self.assertTrue(all(t['bindToAsset']['value'] == main for t in tech.values()))

    def test_console_reports_dashboard_integration_block(self):
        """The final console report contains the Pentester Dashboard
        integration block with the project GitHub URL."""
        main = 'https://example.test/'
        responses = {main: html_response('<p>home</p>')}
        folder, text = self.scan_mock(responses, '--asset', main)
        self.assertIn('PENTESTER DASHBOARD', text)
        self.assertIn('Import the generated technologies.json report', text)
        self.assertIn('https://github.com/eZer-Net/pentester-dashboard/', text)
        self.assertIn('[5/5] REPORT GENERATION', text)
        self.assertIn('✓ Report successfully generated', text)

    def test_full_library_stack_from_source_map_and_catch_all(self):
        """End-to-end: an SPA shell answering a CSS URL (silent soft-404), a
        bundle with a sourceMappingURL answered as binary/octet-stream, and
        embedded sources carrying library signatures."""
        main = 'https://example.test/'
        shell = '<html><body><div id="app"></div><script src="/catchall.js"></script></body></html>'
        map_body = source_map(
            ['webpack://app/src/index.js', 'webpack://app/src/lib.js'],
            ["import {Swiper} from 'swiper/swiper-bundle.js'; __core-js_shared__; import Spinner from 'spin.js/spin.js';",
             '/* Swiper 6.8.1 */ core-js@3.4.1; new Spinner().spin();'])
        responses = {
            main: html_response('<link rel="stylesheet" href="/assets/site.css">'
                                '<script src="/assets/app.js"></script><a href="/press/brands/tb/">tb</a>'),
            main + 'assets/site.css': (200, [('Content-Type', 'text/html')], shell.encode()),
            main + 'assets/app.js': js_response('console.log("app");\n//# sourceMappingURL=/assets/app.js.map\n'),
            main + 'assets/app.js.map': (200, [('Content-Type', 'binary/octet-stream')], map_body),
            main + 'press/brands/tb/': html_response('<p>tb</p>'),
        }
        folder, text = self.scan_mock(responses, '--asset', main, '--depth', '1', '--artifact-depth', '2')
        tech = {t['name']: t for t in json.loads((folder/'technologies.json').read_text())['technologies']}
        self.assertEqual(tech['core-js'].get('version'), '3.4.1')
        self.assertEqual(tech['Swiper'].get('version'), '6.8.1')
        self.assertIn('Spin.js', tech)
        # The catch-all CSS was collected silently and flagged as a soft-404.
        self.assertNotIn(f'┌─[ {main}assets/site.css ]', text)
        run = json.loads((folder/'logs/run.json').read_text())['assets'][0]
        self.assertEqual(run['pathProbe'].get('soft404_responses'), 1)
        inv = rows(folder/'logs/artifacts/inventory.jsonl')
        self.assertTrue(any(a['type'] == 'source-maps' and a['contentType'] == 'binary/octet-stream' for a in inv))
        self.assertEqual(len([a for a in inv if a['type'] == 'extracted-sources']), 2)
        self.assertEqual(validate_technology_report(json.loads((folder/'technologies.json').read_text())), [])


if __name__ == '__main__':
    unittest.main()
