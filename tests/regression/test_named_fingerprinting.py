import tempfile
import unittest
from unittest.mock import patch

from tools.fingerprint_benchmark import replay


class NamedFingerprintWorkflowTests(unittest.TestCase):
    def sample(self, body='', **headers):
        with tempfile.TemporaryDirectory() as directory:
            with patch('httpx.Client', side_effect=AssertionError('unexpected network request')):
                return replay(dict(mime='text/html', path='/test', body=body, headers=headers), directory)

    def test_imported_signals_are_reported_with_accurate_provenance(self):
        found, evidence = self.sample('<title>Grafana</title>', server='Artifactory/7.77.5',
                                      **{'set-cookie': 'i_like_gitea=private; Path=/'})
        for name, method in [('Grafana', 'title document'), ('Artifactory', 'header server'),
                             ('Gitea', 'cookie name')]:
            with self.subTest(name=name):
                row = found[name]
                where, detector, detection = row['source'].splitlines()
                self.assertEqual(where, 'Where detected: https://example.test/test')
                self.assertIn('Rapid7 Recog 3.1.37', detector)
                self.assertEqual(detection, 'Detection method: ' + method)
                self.assertEqual(sum(item['name'] == name for item in evidence), 1)
        self.assertNotIn('private', str(evidence))
        self.assertEqual(found['Artifactory']['version'], '7.77.5')

    def test_inert_titles_and_cookie_values_are_excluded(self):
        for markup in ('<svg><title>Grafana</title></svg>', '<!-- <title>Grafana</title> -->',
                       '<template><title>Grafana</title></template>', '<title>Grafana',
                       '<title>Home</title><title>Grafana</title>'):
            with self.subTest(markup=markup):
                found, _ = self.sample(markup, **{'set-cookie': 'session=i_like_gitea'})
                self.assertTrue({'Grafana', 'Gitea'}.isdisjoint(found))

    def test_iframe_requires_a_live_source_attribute(self):
        url = 'https://tally.so/embed/abc123'
        options = [(f'<iframe src="{url}"></iframe>', True),
                   (f'<img src="{url}">', False),
                   (f'<iframe src="{url}" srcdoc=""></iframe>', False),
                   (f'<iframe src="{url.replace("tally.so", "tally.so.example.test")}"></iframe>', False),
                   ('<iframe src="https://tally.so/embed/{id}"></iframe>', False)]
        for body, expected in options:
            with self.subTest(body=body):
                found, _ = self.sample(body)
                self.assertEqual('Tally' in found, expected)

    def test_widget_signals_must_belong_to_the_same_tag(self):
        src = 'https://static.zdassets.com/ekr/snippet.js?key=redacted'
        positive = f'<script id="ze-snippet" src="{src}"></script>'
        split = f'<script id="ze-snippet"></script><script src="{src}"></script>'
        self.assertIn('Zendesk Web Widget', self.sample(positive)[0])
        self.assertNotIn('Zendesk Web Widget', self.sample(split)[0])

    def test_generator_release_and_provenance(self):
        found, evidence = self.sample('<meta content="Astro v5.11.2" name="generator">')
        self.assertEqual(found['Astro']['version'], '5.11.2')
        self.assertIn('meta generator', found['Astro']['source'])
        self.assertEqual(sum(row['name'] == 'Astro' for row in evidence), 1)
        for body in ('<!-- <meta name="generator" content="Astro v5.11.2"> -->',
                     '<meta name="generator" content="Astro v5.11.2evil">'):
            with self.subTest(body=body):
                self.assertNotIn('Astro', self.sample(body)[0])

    def test_conflicting_versions_stay_in_evidence_and_out_of_dashboard_version(self):
        with tempfile.TemporaryDirectory() as directory:
            found, evidence = replay(dict(mime='text/html', body='<title>Artifacts</title>',
                                          headers=[('Server', 'Artifactory/7.77.5'),
                                                   ('Server', 'Artifactory/7.80.2')]), directory)
        self.assertNotIn('version', found['Artifactory'])
        self.assertEqual({item['version'] for item in evidence if item['name'] == 'Artifactory'},
                         {'7.77.5', '7.80.2'})

    def test_stylesheet_requires_rel_and_never_reports_major_as_a_release(self):
        url = 'https://cdn.jsdelivr.net/npm/@picocss/pico@2/css/pico.min.css'
        found, _ = self.sample(f'<link rel="stylesheet" href="{url}">')
        self.assertIn('Pico CSS', found)
        self.assertNotIn('version', found['Pico CSS'])
        found, _ = self.sample(f'<link rel="preload" href="{url}">')
        self.assertNotIn('Pico CSS', found)

    def test_independent_matrix(self):
        import contextlib
        import io
        from pathlib import Path

        from tools.fingerprint_benchmark import main

        fixture = Path(__file__).resolve().parents[1] / 'fixtures/named_fingerprint_benchmark.json'
        args = ['fingerprint_benchmark.py', '--fixture', str(fixture), '--check']
        with patch('sys.argv', args), patch('httpx.Client', side_effect=AssertionError('unexpected network')):
            with contextlib.redirect_stdout(io.StringIO()) as report:
                self.assertEqual(main(), 0, report.getvalue())
