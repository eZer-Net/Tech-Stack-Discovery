"""Startup, reference extraction and console regressions; no external target calls."""
from contextlib import redirect_stdout
from dataclasses import asdict
from io import StringIO
import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from techfingerprint.cli import main
from techfingerprint.services.collection.discovery import DiscoveryEngine
from techfingerprint.shared.models import ToolStatus
from techfingerprint.ui.views.collection import print_resource
from tests.integration import test_unified as fixtures
from tests.integration.test_unified import local_http, rows
from tests.regression.test_navigation_regression import html, js


class StartupDiscoveryRegressions(TestCase):
    setUp = fixtures.UnifiedTests.setUp
    scan = fixtures.UnifiedTests.scan

    def ready(self):
        return [ToolStatus(n, cmd, 'system', f'/fixture/{cmd}', '1.0.0')
                for n, cmd in [('Retire.js', 'retire'), ('Syft', 'syft'), ('Nmap', 'nmap')]]

    def test_missing_module_stops_before_input_and_workspace(self):
        output = StringIO()
        with patch('techfingerprint.infrastructure.runtime.preflight.runtime_issues', return_value=['httpx: missing']), \
                patch('techfingerprint.app.wiring.ToolManager.check_all', return_value=self.ready()) as check, \
                patch('techfingerprint.app.cli.collect_input') as collect, \
                patch('techfingerprint.app.cli.create_workspace') as workspace, redirect_stdout(output):
            code = main([])
        self.assertEqual(code, 2)
        check.assert_called_once()
        collect.assert_not_called(); workspace.assert_not_called()
        self.assertIn('INSTALLATION REQUIRED', output.getvalue())
        self.assertIn('httpx: missing', output.getvalue())

    def test_missing_external_tool_stops_before_input(self):
        tools = self.ready()
        tools[0] = ToolStatus('Retire.js', 'retire', 'missing')
        with patch('techfingerprint.infrastructure.runtime.preflight.runtime_issues', return_value=[]), \
                patch('techfingerprint.app.wiring.ToolManager.check_all', return_value=tools), \
                patch('techfingerprint.app.cli.collect_input') as collect, redirect_stdout(StringIO()) as output:
            code = main([])
        self.assertEqual(code, 2); collect.assert_not_called()
        self.assertIn('Missing tool: Retire.js', output.getvalue())

    def test_preflight_precedes_input_and_depth_is_framed(self):
        cfg = self.root / 'policy.json'; cfg.write_text(json.dumps(asdict(self.policy)))
        out = self.root / 'results'
        with patch('techfingerprint.infrastructure.runtime.preflight.runtime_issues', return_value=[]), \
                patch('techfingerprint.app.wiring.ToolManager.check_all', return_value=self.ready()), \
                patch('sys.stdin.isatty', return_value=True), \
                patch('builtins.input', side_effect=['2', 'example.test', '', '3', '']), redirect_stdout(StringIO()) as output:
            code = main(['--config', str(cfg), '--results-dir', str(out), '--prepare-only'])
        self.assertEqual(code, 0)
        text = output.getvalue()
        self.assertLess(text.index('TOOLS CHECK'), text.index('ASSET SOURCE'))
        self.assertIn('    ┌─[ SCAN CONFIGURATION ]', text)
        self.assertIn('PAGE NAVIGATION DEPTH', text)
        self.assertIn('ARTIFACT DEPTH', text)
        self.assertIn('Page depth (default: 5) >', text)
        self.assertIn('Artifact depth (default: 1) >', text)
        self.assertIn('│  Page depth     : 3', text)
        self.assertIn('│  Artifact depth : 1', text)
        self.assertIn('✓ Configuration accepted', text)

    def test_absolute_url_never_becomes_false_relative_file(self):
        body = """<script>(function(w,d,s,l,i){var dl=l!='dataLayer'?'&l='+l:''; w.push({'event': 'gtm.js'}); j.src='https://cdn.example.test/gtm.js?id='+i+dl;})(window,document,'script','dataLayer','GTM-X');</script><script src='/assets/main.js'></script>"""
        refs, truncated = DiscoveryEngine().extract('https://example.test/', 'text/html', body, {}, 100)
        self.assertFalse(truncated)
        self.assertIn(('https://cdn.example.test/gtm.js?id=', 'literal', False), refs)
        self.assertIn(('https://example.test/assets/main.js', 'script', True), refs)
        self.assertFalse(any(u == 'https://example.test/gtm.js' for u, *_ in refs))

    def test_real_html_links_and_relative_module_dependencies(self):
        def reply(p,h):
            if p=='/': return html('<script>j.src="https://cdn.example.test/gtm.js?id="+id;</script><script src="/assets/app.js"></script><a href="/about">About</a>')
            if p=='/assets/app.js': return js('/* React v18.2.0 */ import("chunk.js");')
            if p=='/assets/chunk.js': return js('/* jQuery v3.7.1 */')
            return html('<p>About</p>')
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url)
        # The page's own artifact is fetched; the bundle's import is an
        # observation, so the chunk is never requested.
        self.assertEqual({p for p,_ in seen}, {'/', '/assets/app.js', '/about'})
        self.assertIn('React', (folder/'technologies.json').read_text())
        self.assertNotIn('jQuery', (folder/'technologies.json').read_text())

    def interactive_scan(self, url):
        cfg=self.root/'policy.json'; cfg.write_text(json.dumps(asdict(self.policy)))
        out=self.root/'results'
        with patch('techfingerprint.infrastructure.runtime.preflight.runtime_issues', return_value=[]), \
                patch('techfingerprint.app.wiring.ToolManager.check_all', return_value=self.ready()), \
                patch('sys.stdin.isatty', return_value=True), \
                patch('builtins.input', side_effect=['0', '']) as prompts, redirect_stdout(StringIO()) as output:
            code=main(['--asset', url, '--config', str(cfg), '--results-dir', str(out)])
        self.assertEqual(code,0); self.assertEqual(prompts.call_count,2)
        return next(out.iterdir()), output.getvalue()

    def test_external_origin_never_prompts_or_fetches(self):
        def cdn(p,h): return js('import("./chunk.js"); /* React v18.2.0 */') if p=='/app.js' else js('/* jQuery v3.7.1 */')
        with local_http(cdn) as (other, other_seen):
            with local_http(lambda p,h:html(f'<script src="{other}/app.js"></script><a href="{other}/page">Page</a>', headers=[('Set-Cookie','sid=private; Path=/')])) as (url, seen):
                folder, text = self.interactive_scan(url)
        self.assertFalse(other_seen)
        self.assertTrue(all(not c for _,c in other_seen))
        self.assertNotIn('Authorize this origin', text)
        self.assertFalse((folder/'logs/scope-decisions.jsonl').exists())
        self.assertIn('│  Depth : 0 /', text)
        self.assertIn('Out of scope : 2', text)
        self.assertNotIn('jQuery', (folder/'technologies.json').read_text())
        self.assertNotIn('sid=private', text)

    def test_multiple_external_files_are_recorded_without_prompt(self):
        with local_http(lambda p,h:js('not requested')) as (other, other_seen):
            with local_http(lambda p,h:html(f'<script src="{other}/app.js"></script><script src="{other}/second.js"></script>')) as (url, seen):
                folder, text = self.interactive_scan(url)
        self.assertFalse(other_seen)
        self.assertEqual(sum(r['decision']=='outside-origin' for r in rows(folder/'logs/artifacts/references.jsonl')), 2)
        self.assertIn('Out of scope : 2', text)

    def test_console_labels_and_no_control_characters(self):
        with redirect_stdout(StringIO()) as out:
            print_resource('https://example.test/\x1b',2,200,[('html','https://example.test/')],[('js','https://example.test/app.js','queued',2)])
        self.assertIn('│  Depth : 2',out.getvalue())
        self.assertIn('│  HTTP  : 200 OK',out.getvalue())
        self.assertIn('+ JavaScript : app.js',out.getvalue())
        self.assertIn('│  QUEUED DEPENDENCIES',out.getvalue())
        self.assertNotIn('\x1b',out.getvalue())
