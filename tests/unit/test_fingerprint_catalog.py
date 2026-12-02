import hashlib
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from techfingerprint.services.analysis.analyzers.catalog import CatalogAnalyzer, FingerprintCatalog


def product(name, patterns, **other):
    return dict(name=name, category='library', source='https://example.test/spec', license='MIT',
                patterns=patterns, **other)


class CatalogTests(unittest.TestCase):
    def artifact(self, body, **fields):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / 'asset'
        path.write_bytes(body)
        attrs = dict(path=path, mime='application/javascript', url='https://asset.test/app.js',
                     role='primary', complete=True, status=200, headers={}, security={},
                     source='har', protocol_version=None)
        attrs.update(fields)
        return SimpleNamespace(**attrs)

    @staticmethod
    def scan(catalog, artifact):
        analyzer = CatalogAnalyzer(catalog)
        rows = []
        if analyzer.supports(artifact):
            analyzer.analyze(artifact, lambda *row: rows.append(row))
        return rows

    def test_digest_requires_exact_bytes_and_successful_matching_media(self):
        data = b'/*! synthetic JS distribution */\n' + b'const x = {};\n' * 100
        package = dict(name='sample-kit', version='4.2.1', license='MIT', origin='npm',
                       source='https://www.npmjs.com/package/sample-kit/v/4.2.1',
                       files=[['dist/main.js', hashlib.sha256(data).hexdigest()]])
        catalog = FingerprintCatalog([], [package])
        self.assertEqual(self.scan(catalog, self.artifact(data, role='dependency'))[0][:3],
                         ('sample-kit', '4.2.1', 'certain'))
        embedded_mime = 'application/vnd.techstack.source+js'
        embedded = self.artifact(data, source='source-map-embedded', mime=embedded_mime)
        self.assertEqual(self.scan(catalog, embedded)[0][:3], ('sample-kit', '4.2.1', 'certain'))
        for artifact in (self.artifact(data+b' '), self.artifact(data, complete=False),
                         self.artifact(data, mime='text/html'), self.artifact(data, status=404),
                         self.artifact(data, status=206), self.artifact(data, mime=embedded_mime)):
            self.assertEqual(self.scan(catalog, artifact), [])

    def test_relationships_are_semantic_and_artifact_local(self):
        catalog = FingerprintCatalog([
            product('A', [[['header', 'x-powered-by', 'a']]]),
            product('B', [[['header', 'server', 'b']]], requires=['A'], excludes=['C'],
                    implies=['Protocol'], aliases=['Other B']),
            product('C', [[['header', 'server', 'c']]]),
            product('Protocol', [], kind='protocol'),
        ], [])
        artifact = self.artifact(b'', headers={'server': ['b'], 'x-powered-by': ['a']})
        self.assertEqual([(n, c) for n, _, c, *_ in self.scan(catalog, artifact)],
                         [('A', 'likely'), ('B', 'likely'), ('Protocol', 'unsure')])
        artifact.headers['server'].append('c')
        self.assertNotIn('B', {row[0] for row in self.scan(catalog, artifact)})
        artifact.headers = {'server': ['b']}
        self.assertEqual(self.scan(catalog, artifact), [])

    def test_rejects_arbitrary_regex_and_implicit_backend(self):
        for products in ([product('A', [[['regex', 'body', '(a+)+']]])],
                         [product('A', [[['header', 'server', 'a']]], implies=['B']),
                          product('B', [], category_unused='database')]):
            with self.assertRaises(ValueError):
                FingerprintCatalog(products, [])

    def test_script_catalog_matches_real_script_path_not_strings_or_suffix_hosts(self):
        catalog = FingerprintCatalog([
            product('Integration', [[['script', 'sdk.example.test', '/sdk.js']]]),
        ], [])
        for markup, expected in [
            ('<script src="https://sdk.example.test/sdk.js?k=private"></script>', True),
            ('<script src="https://sdk.example.test.fake/sdk.js"></script>', False),
            ('<p>https://sdk.example.test/sdk.js</p>', False),
            ('<template><script src="https://sdk.example.test/sdk.js"></script></template>', False),
        ]:
            rows = self.scan(catalog, self.artifact(markup.encode(), mime='text/html'))
            self.assertEqual(bool(rows), expected)
            self.assertNotIn('private', str(rows))

    def test_literal_template_versions_are_selected_per_observation(self):
        catalog = FingerprintCatalog([
            product('Example SDK', [[['script', 'sdk.example.test', '/v/{version}/app.js']]]),
        ], [])
        for url, expected in [
            ('https://sdk.example.test/v/2.3.4/app.js', '2.3.4'),
            ('https://sdk.example.test/v/2.3.4/app.js?x=9.9.9', '2.3.4'),
            ('https://sdk.example.test/v/latest/app.js', None),
            ('https://sdk.example.test/v/01.2.3/app.js', None),
            ('https://sdk.example.test/v/{version}/app.js', None),
            ('https://sdk.example.test/v/2.3.4/docs/app.js', None),
            ('https://sdk.example.test/v/2.3.4/app.js.txt', None),
        ]:
            markup = f'<script src="{url}"></script>'.encode()
            rows = self.scan(catalog, self.artifact(markup, mime='text/html'))
            self.assertEqual([row[1] for row in rows], [expected] if expected else [])

    def test_reserved_transport_mime_is_not_transport_evidence_by_itself(self):
        for mime, channel, source in [
            ('application/vnd.techstack.tls+json', 'tls', 'tls'),
            ('application/vnd.techstack.websocket+json', 'websocket', 'websocket-handshake'),
        ]:
            catalog = FingerprintCatalog([product('Probe', [[[channel, 'selected', 'value']]])], [])
            body = b'{"selected":"value"}'
            self.assertEqual(self.scan(catalog, self.artifact(body, mime=mime)), [])
            self.assertTrue(self.scan(catalog, self.artifact(body, mime=mime, source=source)))

    def test_different_inline_scripts_cannot_satisfy_one_group(self):
        catalog = FingerprintCatalog([product('Probe', [
            [['inline', 'part1', 'first()'], ['inline', 'part2', 'second()']],
        ])], [])
        for body, expected in [
            (b'<script>first(); second();</script>', True),
            (b'<script>first();</script><script>second();</script>', False),
        ]:
            self.assertEqual(bool(self.scan(catalog, self.artifact(body, mime='text/html'))), expected)

    def test_every_digest_in_shipped_catalog_selects_only_its_package(self):
        from techfingerprint.services.analysis.analyzers.catalog import default_catalog

        catalog = default_catalog()
        analyzer = CatalogAnalyzer(catalog)
        artifact = self.artifact(b'')
        for digest, (name, version, origin, source, media) in catalog.digests.items():
            with self.subTest(name=name, version=version, digest=digest):
                artifact.mime = 'text/css' if media == 'css' else 'application/javascript'
                artifact.content_digest = digest
                evidence = []
                analyzer.analyze_linked(artifact, lambda *row: evidence.append(row))
                self.assertEqual(len(evidence), 1)
                self.assertEqual(evidence[0][:3], (name, version, 'certain'))
                self.assertEqual(source.startswith('https://'), True)
                self.assertIn('npm release' if origin == 'npm' else 'distribution package', evidence[0][3])
                artifact.mime = 'application/json'
                analyzer.analyze_linked(artifact, lambda *row: self.fail(f'Unsupported media: {row}'))
                artifact.mime = 'text/css' if media == 'css' else 'application/javascript'
                artifact.content_digest = ('0' if digest[0] != '0' else '1') + digest[1:]
                self.assertNotIn(artifact.content_digest, catalog.digests)
                analyzer.analyze_linked(artifact, lambda *row: self.fail(f'Unexpected digest match: {row}'))

    def test_each_shipped_script_reference_has_exact_host_path_and_executable_context(self):
        from techfingerprint.services.analysis.analyzers.catalog import default_catalog

        catalog = default_catalog()
        for name, row in catalog.products.items():
            for group in row['patterns']:
                if len(group) != 1 or group[0][0] != 'script':
                    continue
                _, host, template = group[0]
                path = template.replace('{id}', 'product123').replace('{version}', '9.8.7')
                url = f'https://{host}{path}'
                for markup, matched in (
                        (f'<script src="{url}"></script>', True),
                        (f'<script src="https://{host}.fake{path}"></script>', False),
                        (f'<script src="{url}/extra"></script>', False),
                        (f'<script type="application/json" src="{url}"></script>', False),
                        (f'<svg><script src="{url}"></script></svg>', False),
                        (f'<!-- <script src="{url}"></script> -->', False)):
                    with self.subTest(name=name, markup=markup):
                        findings = self.scan(catalog, self.artifact(markup.encode(), mime='text/html'))
                        result = [r for r in findings if r[0] == name]
                        self.assertEqual(bool(result), matched)
                        if result:
                            self.assertEqual(result[0][1], '9.8.7' if '{version}' in template else None)
                            self.assertEqual(result[0][4], row['category'])
                            self.assertNotIn('product123', result[0][3])

    def test_inline_loader_and_module_evidence_rejects_comments_inert_content_and_lookalikes(self):
        from techfingerprint.services.analysis.analyzers.catalog import default_catalog

        catalog = default_catalog()
        snippets = (
            ('Firebase', 'module', "import { initializeApp } from 'https://www.gstatic.com/firebasejs/11.8.0/firebase-app.js';"),
            ('Microsoft Clarity', '', "const s=document.createElement('script'); s.src='https://www.clarity.ms/tag/'+'project123'; document.head.appendChild(s);"),
            ('Intercom', '', "const s=document.createElement('script'); s.src='https://widget.intercom.io/widget/' + APP_ID; window.Intercom = () => {}; document.head.appendChild(s);"),
            ('Google Analytics', '', "function gtag(){dataLayer.push(arguments);} gtag('config', 'G-PROJECT123');"),
        )
        for name, script_type, code in snippets:
            for body, expected in ((code, True), ('/* ' + code + ' */', False),
                                   ('const template = \x60' + code + '\x60;', False)):
                with self.subTest(name=name, body=body):
                    html = f'<script type="{script_type}">{body}</script>'
                    finds = self.scan(catalog, self.artifact(html.encode(), mime='text/html'))
                    self.assertEqual(name in {r[0] for r in finds}, expected)
        code = snippets[0][2]
        finds = self.scan(catalog, self.artifact(f'<script>{code}</script>'.encode(), mime='text/html'))
        self.assertFalse(finds)

    def test_clarity_loader_resolves_simple_iife_parameters(self):
        from techfingerprint.services.analysis.analyzers.catalog import default_catalog

        loader = (
            '(function(c,l,a,r,i,t,y){ c[a]=c[a]||function(){(c[a].q=c[a].q||[]).push(arguments)};'
            't=l.createElement(r);t.async=1;t.src="https://www.clarity.ms/tag/"+i;'
            'y=l.getElementsByTagName(r)[0];y.parentNode.insertBefore(t,y);})'
            '(window,document,"clarity","script","fixture123");'
        )
        catalog = default_catalog()
        for code, expected in ((loader, True), (loader.replace('"script"', '"img"'), False)):
            artifact = self.artifact(f'<script>{code}</script>'.encode(), mime='text/html')
            self.assertEqual('Microsoft Clarity' in {r[0] for r in self.scan(catalog, artifact)}, expected)

    def test_conditional_intercom_loader_can_reference_official_url(self):
        from techfingerprint.services.analysis.analyzers.catalog import default_catalog

        loader = (
            "const widget = 'https://widget.intercom.io/widget/demo123';"
            "const script = document.createElement('script');"
            "script.src = window.useOfficial ? widget : '/local/widget.js';"
            "document.head.appendChild(script);"
        )
        for code, expected in ((loader, True), (loader.replace('? widget :', '? widget + suffix :'), False)):
            artifact = self.artifact(f'<script>{code}</script>'.encode(), mime='text/html')
            rows = self.scan(default_catalog(), artifact)
            self.assertEqual('Intercom' in {r[0] for r in rows}, expected)

    def test_linked_js_keeps_module_evidence_but_does_not_project_headers(self):
        catalog = FingerprintCatalog([
            product('SDK', [[['module', 'www.gstatic.com', '/firebasejs/{version}/firebase-app.js']]]),
            product('Server', [[['header', 'server', 'backend']]]),
        ], [])
        artifact = self.artifact(b"import 'https://www.gstatic.com/firebasejs/9.4.0/firebase-app.js';",
                                 headers={'server': ['backend']}, role='dependency')
        analyzer = CatalogAnalyzer(catalog)
        self.assertTrue(analyzer.supports(artifact))
        rows = []
        analyzer.analyze_linked(artifact, lambda *row: rows.append(row))
        self.assertEqual([(r[0], r[1]) for r in rows], [('SDK', '9.4.0')])

    def test_large_malformed_js_string_does_not_expose_embedded_code(self):
        from techfingerprint.services.analysis.analyzers.catalog_script import observe_script

        quoted = chr(96) + ("gtag('config', 'G-EXAMPLE1');\\" * 1400) + '\\'
        self.assertEqual(list(observe_script(quoted, inline=True)), [])
