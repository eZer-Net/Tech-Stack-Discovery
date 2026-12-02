import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from tools.fingerprint_benchmark import replay


class ExternalFingerprintTests(unittest.TestCase):
    def test_wappalyzergo_records_engine_and_fingerprint_license_separately(self):
        from hashlib import sha256

        from tools.import_external_fingerprints import import_snapshot

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'LICENSE.md').write_text('MIT License\n')
            raw = json.dumps({'apps': {'Example Engine': {
                'cats': [22], 'headers': {'Server': 'Example Engine'},
            }}}).encode()
            (root / 'fingerprints_data.json').write_bytes(raw)
            (root / 'categories_data.json').write_text('{"22":{"name":"Web servers"}}')
            result = import_snapshot(root, 'wappalyzergo', 'a' * 40, [])
        self.assertEqual(result['upstream']['engine_license'], 'MIT')
        self.assertEqual(result['upstream']['data_license'], 'GPL-3.0')
        self.assertEqual(result['upstream']['sha256']['fingerprints_data.json'], sha256(raw).hexdigest())
        self.assertEqual(result['products'][0]['category'], 'web_servers')
        self.assertEqual(result['products'][0]['license'], 'GPL-3.0')

    @unittest.skipUnless(shutil.which('ruby'), 'WhatWeb conversion uses the Ruby parser')
    def test_whatweb_static_adapter_never_evaluates_plugin_code(self):
        from tools.import_external_fingerprints import normalize_whatweb

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sentinel = root / 'executed'
            plugin = root / 'example.rb'
            plugin.write_text('Plugin.define do\n'
                              'name "Example Engine"\n'
                              'matches [\n'
                              r'{ :search => "headers[server]", :version => /^Example Engine\/([\d.]+)$/ },' '\n'
                              ']' '\nend\n')
            dynamic = root / 'dynamic.rb'
            dynamic.write_text(f'File.write("{sentinel}", "unexpected")\n'
                               'Plugin.define do\nname "Dynamic Engine"\n'
                               'matches [{:search=>"headers[server]", :regexp=>/^Dynamic Engine$/}]\nend\n')
            data = normalize_whatweb([dynamic, plugin], 'https://github.com/example/whatweb/blob/abcd', [])
        self.assertFalse(sentinel.exists())
        self.assertEqual([item['name'] for item in data['products']], ['Example Engine'])
        self.assertEqual(data['products'][0]['patterns'],
                         [[['header_pattern', 'server', 'Example Engine/{version}']]])

    def test_imported_rules_keep_version_and_drop_runtime_and_weak_patterns(self):
        from tools.import_external_fingerprints import normalize_wappalyzer

        feed = {'Example Engine': {
            'cats': [22],
            'headers': {'Server': r'^Example Engine/([\d.]+)$\;version:\1',
                        'X-Secret': ''},
            'scriptSrc': [r'assets\.example\.org/sdk/engine\.js',
                          r'engine\.js\;confidence:50'],
            'js': {'window.exampleEngine': ''},
            'implies': 'Example Language',
        }, 'Requires Browser': {
            'cats': [18], 'requires': 'Example Engine',
            'meta': {'generator': '^Requires Browser$'},
        }}
        root = 'https://github.com/HTTPArchive/wappalyzer/blob/' + 'a' * 40
        data = normalize_wappalyzer({'e.json': feed}, root, [])
        names = {item['name'] for item in data['products']}
        self.assertEqual(names, {'Example Engine'})
        self.assertEqual(data['excluded']['unavailable_header'], 1)
        self.assertEqual(data['excluded']['unavailable_js'], 1)
        self.assertEqual(data['excluded']['dependency_scope'], 1)
        self.assertEqual(data['excluded']['partial_confidence'], 1)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'extra.json'
            path.write_text(json.dumps({'schema': 1, **data}))
            with patch.dict('os.environ', {'TECH_STACK_DISCOVERY_EXTRA_FINGERPRINTS': str(path)}):
                for markup, expect in (
                    ('<script src="https://assets.example.org/sdk/engine.js"></script>', True),
                    ('<script src="https://assets.example.org.invalid/sdk/engine.js"></script>', False),
                    ('<script src="https://example.org/engine.js"></script>', False),
                ):
                    with tempfile.TemporaryDirectory() as case:
                        found, _ = replay(dict(body=markup, mime='text/html', headers={}), case)
                    self.assertEqual('Example Engine' in found, expect)
                with tempfile.TemporaryDirectory() as case:
                    found, _ = replay(dict(body='', mime='text/html',
                                           headers={'Server': 'Example Engine/1.2.3'}), case)
            self.assertEqual(found['Example Engine']['version'], '1.2.3')

    def test_shared_predicate_and_existing_name_are_excluded(self):
        from tools.import_external_fingerprints import normalize_wappalyzer

        script = r'assets\.example\.org/sdk/widget\.js'
        source = {'w.json': {
            'Widget A': {'cats': [1], 'scriptSrc': script},
            'Widget B': {'cats': [1], 'scriptSrc': script},
            'WordPress': {'cats': [1], 'meta': {'generator': '^WordPress$'}},
        }}
        data = normalize_wappalyzer(source, 'https://github.com/example/data/blob/123', [])
        self.assertEqual(data['products'], [])
        self.assertEqual(data['excluded']['ambiguous_predicate'], 1)
        self.assertEqual(data['excluded']['existing_product'], 1)

    def test_literal_generator_and_anchored_script_are_narrowed_conservatively(self):
        from tools.import_external_fingerprints import normalize_wappalyzer

        feed = {'Example CMS': {'meta': {'generator': 'Example CMS'}},
                'Example Widget': {'scriptSrc': r'vendor\.example\.org/sdk/widget\.js$'}}
        data = normalize_wappalyzer({'e.json': feed}, 'https://github.com/example/data/blob/123', [])
        self.assertEqual(data['accepted_products'], 2)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'extra.json'
            path.write_text(json.dumps({'schema': 1, **data}))
            for suffix, content, expected in (('', 'Example CMS', {'Example CMS', 'Example Widget'}),
                                               ('?v=1', 'A different Example CMS page', set()),
                                               ('?', 'Example CMS fork', set())):
                body = f'<meta name="generator" content="{content}">'
                body += f'<script src="https://vendor.example.org/sdk/widget.js{suffix}"></script>'
                with patch.dict('os.environ', {'TECH_STACK_DISCOVERY_EXTRA_FINGERPRINTS': str(path)}):
                    with tempfile.TemporaryDirectory() as case:
                        found, _ = replay(dict(body=body, mime='text/html', headers={}), case)
                self.assertEqual({'Example CMS', 'Example Widget'} & found.keys(), expected)

    def test_exact_brand_host_can_identify_a_script_integration(self):
        from tools.import_external_fingerprints import normalize_wappalyzer

        feed = {'Example Widget': {'scriptSrc': r'//sdk\.examplewidget\.org/'},
                'Shared Widget': {'scriptSrc': r'cdn\.somehost\.net/'}}
        data = normalize_wappalyzer({'e.json': feed}, 'https://github.com/example/data/blob/123', [])
        self.assertEqual([row['name'] for row in data['products']], ['Example Widget'])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'extra.json'
            path.write_text(json.dumps({'schema': 1, **data}))
            with patch.dict('os.environ', {'TECH_STACK_DISCOVERY_EXTRA_FINGERPRINTS': str(path)}):
                for src, expected in (('https://sdk.examplewidget.org/files/setup.js', True),
                                      ('https://sdk.examplewidget.org.invalid/files/setup.js', False),
                                      ('https://sdk.examplewidget.org/', False)):
                    with tempfile.TemporaryDirectory() as case:
                        found, _ = replay(dict(body=f'<script src="{src}"></script>',
                                               mime='text/html', headers={}), case)
                    self.assertEqual('Example Widget' in found, expected)
