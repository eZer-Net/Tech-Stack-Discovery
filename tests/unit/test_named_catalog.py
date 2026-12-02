import unittest
import json
from pathlib import Path

from techfingerprint.services.analysis.aggregator import canonical_name
from techfingerprint.services.analysis.analyzers.catalog import FingerprintCatalog, _load


def product(name, *patterns, **fields):
    return dict(name=name, patterns=list(patterns), source='https://example.test/spec',
                license='BSD-2-Clause', category='web_server', **fields)


def detect(catalog, *facts):
    return {(name, version) for name, version, *_ in catalog.match(set(facts), {}, ())}


class NamedCatalogTests(unittest.TestCase):
    def test_bundled_catalogs_are_loaded_and_have_distinct_named_rules(self):
        root = Path(__file__).resolve().parents[2] / 'config'
        catalog = _load(root)
        names, groups, digests = {}, {}, set()
        for path in sorted(root.glob('fingerprints*.json')):
            data = json.loads(path.read_text(encoding='utf-8'))
            for row in data['products']:
                name = row['name']
                self.assertEqual(catalog.products[name], row)
                normalized = canonical_name(name).casefold()
                self.assertNotIn(normalized, names, (names.get(normalized), name))
                names[normalized] = name
                if 'recog' in path.stem:
                    self.assertEqual((row['origin'], row['license']), ('rapid7-recog', 'BSD-2-Clause'))
                    self.assertTrue(row['source'].startswith('https://github.com/rapid7/recog/'))
                for group in row['patterns']:
                    predicate = frozenset(tuple(atom) for atom in group)
                    self.assertEqual(len(predicate), len(group), (path, name, group))
                    self.assertNotIn(predicate, groups, (groups.get(predicate), name, group))
                    groups[predicate] = name
        packages = json.loads((root / 'fingerprint_packages.json').read_text(encoding='utf-8'))
        for row in packages['packages']:
            for _, digest in row['files']:
                self.assertEqual(catalog.digests[digest][:4],
                                 (row['name'], row['version'], row['origin'], row['source']))
                digests.add(digest)
        self.assertEqual(set(catalog.products), set(names.values()))
        self.assertEqual(set(catalog.digests), digests)

    def test_case_sensitive_versioned_banner_and_boundaries(self):
        rule = ['header_pattern', 'server', 'Example/{version}']
        catalog = FingerprintCatalog([product('Example', [rule])], [])
        for sample, want in [('Example/1.2.3', {('Example', '1.2.3')}),
                             ('Example/1.2.3evil', set()), ('Not Example/1.2.3', set()),
                             ('example/1.2.3', set()), ('Example/1..2', set())]:
            with self.subTest(sample=sample):
                self.assertEqual(detect(catalog, ('header', 'server', sample)), want)

    def test_version_choice_with_existing_context_relationships(self):
        catalog = FingerprintCatalog([
            product('Base', [['meta', 'generator', 'Base']]),
            product('Alternative', [['header', 'server', 'Alternate']]),
            product('Tool', [['header_pattern', 'x-powered-by', 'Tool {version}']],
                    requires=['Base'], excludes=['Alternative']),
        ], [])
        header = ('header', 'x-powered-by', 'Tool 3.4')
        base = ('meta', 'generator', 'Base')
        self.assertEqual(detect(catalog, header), set())
        self.assertEqual(detect(catalog, header, base), {('Base', None), ('Tool', '3.4')})
        self.assertEqual(detect(catalog, header, base, ('header', 'server', 'Alternate')),
                         {('Base', None), ('Alternative', None)})

    def test_arbitrary_regex_and_unavailable_headers_are_rejected(self):
        for rule in [['header_pattern', 'server', '(x+)+' ],
                     ['header_pattern', 'authorization', 'Product/{version}'],
                     ['header_pattern', 'server', 'AB/{version}'],
                     ['header_pattern', 'server', 'Server/{version}/{version}']]:
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                FingerprintCatalog([product('Example', [rule])], [])

    def test_importer_keeps_supported_evidence_and_filters_unsupported_shapes(self):
        from xml.etree import ElementTree as ET

        from tools.import_recog_catalog import candidate

        banner = ET.fromstring(
            r'<fingerprint pattern="^(?i:custom)/([\d.]+)$">'
            '<param pos="0" name="service.product" value="Example"/>'
            '<param pos="1" name="service.version"/>'
            '<example service.version="2.0">custom/2.0</example></fingerprint>'
        )
        with self.assertRaisesRegex(ValueError, 'unsupported_pattern'):
            candidate(banner, 'http_header.server', set())
        banner.set('pattern', r'(?i)^custom/([\d.]+)$')
        self.assertEqual(candidate(banner, 'http_header.server', set()),
                         ('Example', [('header_pattern', 'server', '(?i)custom/{version}')]))
        with self.assertRaisesRegex(ValueError, 'native_product_or_alias'):
            candidate(banner, 'http_header.server', {'example'})
        banner.find('example').set('service.version', '999')
        with self.assertRaisesRegex(ValueError, 'no_compatible_upstream_example'):
            candidate(banner, 'http_header.server', set())

    def test_source_digest_mismatch_rejects_input(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        from tools.import_recog_catalog import read_verified

        with TemporaryDirectory() as directory:
            path = Path(directory) / 'COPYING'
            path.write_text('different license', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Unreviewed Recog input'):
                read_verified(path, '0' * 64)

    def test_positive_and_boundary_negative_for_each_shipped_new_alternative(self):
        from html import escape
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace

        from techfingerprint.services.analysis.analyzers.catalog import CatalogAnalyzer, default_catalog

        catalog = default_catalog()
        analyzer = CatalogAnalyzer(catalog)
        rows = [row for row in catalog.products.values()
                if row.get('origin') == 'rapid7-recog' or row.get('origin', '').startswith('official-docs-')]
        self.assertGreaterEqual(len(rows), 170)

        def render(group, mutate_index):
            title = []
            markup = []
            headers = {}
            cookies = []
            script = {}
            for index, (channel, key, template) in enumerate(group):
                value = template.removeprefix('(?i)').replace('{version}', '9.2.3')
                value = value.replace('{id}', 'testAbCd1234')
                if index == mutate_index:
                    value += 'Unrelated'
                if channel in ('header', 'header_pattern'):
                    headers.setdefault(key, []).append(value)
                elif channel == 'cookie':
                    cookies.append(value)
                elif channel == 'title':
                    title.append('<title>' + escape(value) + '</title>')
                elif channel == 'meta_pattern':
                    markup.append(f'<meta name="{key}" content="{escape(value)}">')
                elif channel == 'script':
                    script['src'] = f'https://{key}{value}'
                elif channel == 'module':
                    markup.append(f'<script type="module">import "https://{key}{value}";</script>')
                elif channel == 'relative_script':
                    markup.append(f'<script src="/docs/{escape(value)}"></script>')
                elif channel == 'server_component':
                    headers.setdefault('server', []).append(f'Apache/2.4.62 (Unix) {value}/9.2.3')
                elif channel == 'style':
                    markup.append(f'<link rel="stylesheet" href="https://{key}{value}">')
                elif channel == 'embed':
                    markup.append(f'<iframe src="https://{key}{value}"></iframe>')
                elif channel == 'dom' and key == 'script.id':
                    script['id'] = value
                else:
                    self.fail(f'Test fixture has no renderer for {channel} {key}')
            if script:
                attrs = ' '.join(f'{key}="{escape(value)}"' for key, value in script.items())
                markup.append(f'<script {attrs}></script>')
            return ''.join(title + markup), headers, {'cookies': {'names': cookies}}

        with TemporaryDirectory() as directory:
            path = Path(directory) / 'index.html'
            for row in rows:
                for group in row['patterns']:
                    version = '9.2.3' if any('{version}' in value or channel == 'server_component'
                                             for channel, _, value in group) else None
                    for mutate_index in [None, *range(len(group))]:
                        with self.subTest(name=row['name'], group=group, mutated=mutate_index):
                            if mutate_index is not None and group[mutate_index][0] == 'embed':
                                # Appending characters to a valid embed ID can create a second valid ID.
                                changed = [atom.copy() for atom in group]
                                changed[mutate_index][1] += '.example.test'
                                html, headers, security = render(changed, None)
                            else:
                                html, headers, security = render(group, mutate_index)
                            path.write_text(html, encoding='utf-8')
                            artifact = SimpleNamespace(path=path, mime='text/html', source='har',
                                    url='https://example.test/', role='primary', complete=True,
                                    status=200, headers=headers, security=security)
                            matches = []
                            analyzer.analyze(artifact, lambda *result: matches.append(result))
                            found = [(name, observed) for name, observed, *_ in matches if name == row['name']]
                            self.assertEqual(found, [(row['name'], version)] if mutate_index is None else [])
