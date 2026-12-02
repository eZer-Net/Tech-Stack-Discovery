import json
import tempfile
import unittest

from tools.fingerprint_benchmark import replay


class CatalogExpansionTests(unittest.TestCase):
    def analyze(self, body='', mime='text/html', **headers):
        with tempfile.TemporaryDirectory() as directory:
            found, _ = replay(dict(body=body, mime=mime, headers=headers), directory)
        return found

    def test_apache_component_requires_a_token_in_the_same_server_value(self):
        found = self.analyze(server='Apache/2.4.58 (Unix) mod_wsgi/4.9.4')
        self.assertEqual(found['Apache mod_wsgi']['version'], '4.9.4')
        self.assertIn('Rapid7 Recog 3.1.37', found['Apache mod_wsgi']['source'])
        for value in ('nginx mod_wsgi/4.9.4', 'Apache/2.4.58 (mod_wsgi/4.9.4)',
                      'Apache/2.4.58 my_mod_wsgi/4.9.4', 'Apache/2.4.58, nginx mod_wsgi/4.9.4'):
            with self.subTest(value=value):
                self.assertNotIn('Apache mod_wsgi', self.analyze(server=value))

    def test_different_sphinx_scripts_must_be_in_live_markup(self):
        options = '<script src="../_static/documentation_options.js?v=123"></script>'
        tools = '<script src="../_static/doctools.js?v=456"></script>'
        self.assertIn('Sphinx', self.analyze(options + tools))
        for body in (options, options * 2, options + '<!--' + tools + '-->',
                     options + tools.replace('../_static/', '//external.test/_static/')):
            with self.subTest(body=body):
                self.assertNotIn('Sphinx', self.analyze(body))

    def test_release_banner_ignores_nonleading_comment_and_string(self):
        banner = '/*! URI.js v1.17.0 https://medialize.github.io/URI.js/ */'
        mime = 'application/javascript'
        found = self.analyze(banner + '\n(function(){})();', mime)
        self.assertEqual(found['URI.js']['version'], '1.17.0')
        for body in ('var a = 1;\n' + banner, 'var a = ' + repr(banner),
                     banner.replace('medialize.github.io', 'medialize.github.io.example.test')):
            with self.subTest(body=body):
                self.assertNotIn('URI.js', self.analyze(body, mime))

    def test_sdk_reference_requires_the_documented_host_and_executable_element(self):
        src = 'https://web.squarecdn.com/v1/square.js'
        markup = '<script src="{}"></script>'
        found = self.analyze(markup.format(src))
        self.assertIn('Square Web Payments SDK', found)
        self.assertNotIn('version', found['Square Web Payments SDK'])
        for body in (markup.format(src.replace('web.squarecdn.com', 'web.squarecdn.com.invalid')),
                     markup.format(src + '.bak'), markup.format(src).replace('<script ', '<script type="application/json" '),
                     '<!--' + markup.format(src) + '-->'):
            with self.subTest(body=body):
                self.assertNotIn('Square Web Payments SDK', self.analyze(body))

    def test_sdk_static_import_requires_executable_module_syntax(self):
        statement = "import * as lib from 'https://unpkg.com/maplibre-gl@6.20.0/dist/maplibre-gl.mjs';"
        found = self.analyze('<script type="module">' + statement + '</script>')
        self.assertEqual(found['MapLibre GL JS']['version'], '6.20.0')
        for script in ('<script>' + statement + '</script>',
                       '<script type="module">/*' + statement + '*/</script>',
                       '<script type="module">' + repr(statement) + '</script>'):
            self.assertNotIn('MapLibre GL JS', self.analyze(script))

    def test_module_reexports_use_a_literal_specifier(self):
        url = 'https://unpkg.com/maplibre-gl@6.20.0/dist/maplibre-gl.mjs'
        for statement in (f'export*from"{url}"',
                          f'const x=1;export * as map from "{url}";',
                          f'const x=1\nexport * as map from "{url}";',
                          f'export {{from as map}} from "{url}";'):
            with self.subTest(statement=statement):
                found = self.analyze(f'<script type="module">{statement}</script>')
                self.assertEqual(found['MapLibre GL JS']['version'], '6.20.0')
        for statement in (f'const x = "export*from"; "{url}";',
                          f'export default "{url}";',
                          f'function x(){{;export * from "{url}";}}',
                          f'export {{map duplicate}} from "{url}";',
                          f'export * from "{url}" + "suffix";',
                          f'export {{map}};from "{url}";',
                          f'export * from `{url}`;',
                          f'/* export*from"{url}"; */'):
            with self.subTest(statement=statement):
                self.assertNotIn('MapLibre GL JS',
                                 self.analyze(f'<script type="module">{statement}</script>'))

    def test_d3_release_requires_code_shape_and_version(self):
        source = '!function(){var d3={version:"3.5.16"};var d3_arraySlice=[].slice;}();'
        mime = 'application/javascript'
        self.assertEqual(self.analyze(source, mime)['D3.js']['version'], '3.5.16')
        release = source.replace(';var', '; // semver\nvar', 1)
        self.assertEqual(self.analyze(release, mime)['D3.js']['version'], '3.5.16')
        for body in (source.replace('d3_arraySlice', 'arraySlice'),
                     source.replace('3.5.16', '3.5.16junk'),
                     '/* readable example: ' + source + ' */'):
            self.assertNotIn('D3.js', self.analyze(body, mime))

    def test_backbone_release_requires_the_umd_wrapper_and_one_export_receiver(self):
        source = ('(function(root,factory){define(["underscore","jquery","exports"],function(_,j,e){'
                  'root.Backbone=factory(root,e,_,j);});})(this,function(root,api,_,j){'
                  'var previous=root.Backbone;api.VERSION="1.1.2";api.$=j;'
                  'api.noConflict=function(){root.Backbone=previous;return this;};'
                  'api.emulateHTTP=false;api.emulateJSON=false;});')
        mime = 'application/javascript'
        self.assertEqual(self.analyze(source, mime)['Backbone.js']['version'], '1.1.2')
        for body in (source.replace('root.Backbone=factory', 'root.Something=factory'),
                     source.replace('api.noConflict', 'unrelated.noConflict'),
                     repr(source), '/*' + source + '*/'):
            self.assertNotIn('Backbone.js', self.analyze(body, mime))

    def test_database_info_requires_document_structure_and_api_context(self):
        info = {'name': 'node', 'cluster_name': 'search', 'cluster_uuid': 'sQj1b9cZQICv0b8iYc3y5A',
                'tagline': 'The OpenSearch Project: https://opensearch.org/',
                'version': {'number': '2.11.1', 'distribution': 'opensearch', 'lucene_version': '9.7.0'}}
        for path, body, expected in (
            ('/', info, True),
            ('/example.json', info, False),
            ('/', {**info, 'version': {'number': '2.11.1'}}, False),
            ('/', {**info, 'tagline': 'You Know, for Search'}, False),
        ):
            with tempfile.TemporaryDirectory() as directory:
                found, _ = replay(dict(body=json.dumps(body), mime='application/json', path=path,
                                       headers={}), directory)
            self.assertEqual('OpenSearch' in found, expected)
            self.assertNotIn('Elasticsearch', found)
            if expected:
                self.assertEqual(found['OpenSearch']['version'], '2.11.1')

    def test_database_release_is_taken_from_the_product_document(self):
        examples = (
            ('Elasticsearch', '9.2.0', 'cluster_uuid',
             {'name': 'node', 'cluster_name': 'search', 'cluster_uuid': 'QIpRB53HS1KSVYWtjP_rqg',
              'tagline': 'You Know, for Search', 'version': {'number': '9.2.0', 'lucene_version': '10.3.1'}}),
            ('Apache CouchDB', '3.0.0', 'vendor',
             {'couchdb': 'Welcome', 'version': '3.0.0', 'vendor': {'name': 'The Apache Software Foundation'}}),
            ('Neo4j', '2026.03', 'bolt_direct',
             {'neo4j_version': '2026.03', 'neo4j_edition': 'enterprise',
              'bolt_direct': 'bolt://example.test:7687', 'query': 'https://example.test/db/{databaseName}/query/v2'}),
        )
        for name, version, required, body in examples:
            with self.subTest(name=name):
                for content, expected in ((body, True), ({**body, required: None}, False)):
                    with tempfile.TemporaryDirectory() as directory:
                        found, _ = replay(dict(body=json.dumps(content), mime='application/json', path='/',
                                               headers={}), directory)
                    self.assertEqual(name in found, expected)
                    if expected:
                        self.assertEqual(found[name]['version'], version)
                        self.assertIn('Structured Artifact Analyzer', found[name]['source'])

    def test_new_release_comment_families_require_their_companion_markers(self):
        cases = (
            ('imagesLoaded', '3.1.8', 'javascript', 'MIT License',
             'imagesLoaded PACKAGED v3.1.8\nJavaScript is all like "Ready?"\nMIT License'),
            ('Clipboard.js', '2.0.11', 'javascript', 'clipboardjs.com',
             'clipboard.js v2.0.11\nhttps://clipboardjs.com/'),
            ('Lunr.js', '2.3.9', 'javascript', 'lunrjs.com',
             'lunr - http://lunrjs.com - Search - 2.3.9'),
            ('Normalize.css', '8.0.1', 'css', 'github.com/necolas',
             'normalize.css v8.0.1 | MIT License | github.com/necolas/normalize.css'),
            ('Mailcheck', '1.1', 'javascript', 'Receivd',
             'Mailcheck https://github.com/Kicksend/mailcheck\nAuthor\nDerrick Ko (@derrickko)\n\n'
             'License\nCopyright (c) 2012 Receivd, Inc.\n\nLicensed under the MIT License.\n\nv 1.1'),
            ('jQuery Cookie', '1.1', 'javascript', 'carhartl',
             'jQuery Cookie Plugin v1.1\nhttps://github.com/carhartl/jquery-cookie'),
            ('Raven.js', '1.1.18', 'javascript', 'getsentry',
             'Raven.js 1.1.18 (8ad15bc) | github.com/getsentry/raven-js'),
        )
        for name, version, language, marker, banner in cases:
            with self.subTest(name=name):
                mime = 'text/css' if language == 'css' else 'application/javascript'
                self.assertEqual(self.analyze(f'/*! {banner} */', mime)[name]['version'], version)
                self.assertNotIn(name, self.analyze(f'/*! {banner.replace(marker, "unrelated")} */', mime))
