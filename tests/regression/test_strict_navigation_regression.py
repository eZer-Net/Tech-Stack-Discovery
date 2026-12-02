"""Strict host, error branches and observable navigation: local/mock only."""
from contextlib import redirect_stdout
from dataclasses import asdict
from io import StringIO
import json
from unittest import TestCase
from unittest.mock import patch
import httpx
from tests.integration import test_unified as fixtures
from tests.integration.test_unified import local_http, rows
from tests.regression.test_navigation_regression import html, js
from techfingerprint.services.collection.discovery import DiscoveryEngine
from techfingerprint.infrastructure.configuration.settings import CollectionPolicy
from techfingerprint.cli import main


class StrictNavigationRegressions(TestCase):
    setUp = fixtures.UnifiedTests.setUp
    scan = fixtures.UnifiedTests.scan

    def test_failed_page_also_expands_and_siblings_precede_deeper_pages(self):
        responses = {
            '/': html('<a href="/missing">missing</a><a href="/profile.html">profile</a><a href="/price">price</a>'),
            '/missing': html('<a href="/error-child">child</a><script src="/error.js"></script>', 404),
            '/profile.html': html('<a href="/help">help</a><script src="/profile.js"></script>'),
            '/price': html('<a href="/terms">terms</a>'),
            '/profile.js': js('import("./chunk.js");'),
            '/chunk.js': js('/* jQuery v3.7.1 */'),
            '/error-child': html('child', 404),
            '/error.js': js('/* React v18.2.0 */'),
            '/help': html('help'), '/terms': html('terms'),
        }
        with local_http(lambda p,h: responses[p]) as (url, seen):
            folder = self.scan('--asset', url)
        # Pages of every depth run before artifact fetches; a fetched
        # script's own import (chunk.js) stays an observation.
        self.assertEqual([p for p,_ in seen], ['/', '/missing', '/profile.html', '/price', '/error-child', '/help', '/terms', '/error.js', '/profile.js'])
        refs = rows(folder/'logs/artifacts/references.jsonl')
        self.assertEqual({r['decision'] for r in refs if r['url'].endswith(('/error-child','/error.js'))}, {'queued'})
        inv = rows(folder/'logs/artifacts/inventory.jsonl')
        self.assertEqual({r['url'].split(url)[1]:r['depth'] for r in inv}, {'/':0,'/missing':1,'/profile.html':1,'/price':1,'/error.js':1,'/profile.js':1,'/error-child':2,'/help':2,'/terms':2})
        self.assertIn('React', (folder/'technologies.json').read_text())

    def test_all_ordinary_client_error_bodies_are_analyzed_and_schedule_work(self):
        status_codes = (400, 401, 403, 404, 410, 422)
        def reply(p,h):
            if p=='/': return html(''.join(f'<a href="/{n}">{n}</a>' for n in status_codes) + '<a href="/ok">ok</a>')
            if p=='/ok': return html('<a href="/last">last</a>')
            if p=='/last': return html('end')
            if p=='/blocked.js': return js('/* React v18.2.0 */')
            if p=='/error-child': return html('child', 404)
            return html('<script src="/blocked.js"></script><a href="/error-child">child</a>', int(p[1:]))
        with local_http(reply) as (url,seen): folder=self.scan('--asset',url)
        self.assertEqual([p for p,_ in seen], ['/',*[f'/{n}' for n in status_codes],'/ok','/error-child','/last','/blocked.js'])
        refs=rows(folder/'logs/artifacts/references.jsonl')
        # First discovery queues each target; the other five 4xx pages see duplicates.
        self.assertIn('queued', {r['decision'] for r in refs if r['url'].endswith('/blocked.js')})
        self.assertIn('queued', {r['decision'] for r in refs if r['url'].endswith('/error-child')})
        self.assertTrue(all(r['decision'] in ('queued','duplicate') for r in refs if r['url'].endswith(('/blocked.js','/error-child'))))
        self.assertEqual(sum(r['decision']=='duplicate' for r in refs if r['kind'] in ('script','a')), 10)
        self.assertIn('React',(folder/'technologies.json').read_text())

    def test_domain_subdomain_sibling_and_suffix_hosts_never_contacted(self):
        real_client = httpx.Client
        calls=[]
        def reply(req):
            calls.append(str(req.url))
            if req.url.path=='/':
                return httpx.Response(200,headers={'Content-Type':'text/html'},content=b'<script src="https://cdn.example.test/app.js"></script><a href="https://example.test/parent">parent</a><a href="https://other.api.example.test/child">child</a><a href="https://api.example.test.evil.test/">suffix</a><a href="/ok">ok</a><a href="/redirect">redirect</a>')
            if req.url.path=='/redirect': return httpx.Response(302,headers={'Location':'https://cdn.example.test/landing'})
            return httpx.Response(200,headers={'Content-Type':'text/html'},content=b'<p>ok</p>')
        with patch('techfingerprint.services.collection.transport.http.httpx.Client',side_effect=lambda *a,**kw:real_client(*a,transport=httpx.MockTransport(reply),**kw)):
            folder=self.scan('--asset','https://api.example.test/')
        self.assertEqual(calls,['https://api.example.test/','https://api.example.test/ok','https://api.example.test/redirect'])
        self.assertEqual(sum(r['decision']=='outside-origin' for r in rows(folder/'logs/artifacts/references.jsonl')),4)
        self.assertEqual(rows(folder/'logs/artifacts/http/exchanges.jsonl')[-1]['stopCode'],'redirect_outside_scope')

    def test_explicit_navigation_links_keep_page_depth(self):
        def reply(p,h):
            if p=='/': return html('<link rel="next" href="/price"><map><area href="/profile.html"></map><script src="/app.js"></script>')
            if p=='/app.js': return js('window.location.href="/auth"; location.assign("/test"); const api="/api/action";')
            return html('end')
        with local_http(reply) as (url,seen): folder=self.scan('--asset',url,'--depth','1')
        self.assertEqual([p for p,_ in seen],['/','/price','/profile.html','/app.js','/auth','/test'])
        refs=rows(folder/'logs/artifacts/references.jsonl')
        self.assertTrue(all(r['depth']==1 for r in refs if r['kind'] in ('navigation','area')))
        self.assertTrue(any(r['url'].endswith('/api/action') and r['decision']=='observe-only' for r in refs))

    def test_console_reports_children_depth_no_references_and_error_observations(self):
        def reply(p,h):
            if p=='/': return html('<a href="/missing">missing</a><a href="/profile.html">profile</a><script src="/app.js"></script>')
            if p=='/missing': return html('<a href="/no">no</a>',404)
            if p=='/no': return html('end')
            if p=='/app.js': return js('/* no references */')
            return html('end')
        cfg=self.root/'policy.json'; cfg.write_text(json.dumps(asdict(self.policy)))
        with local_http(reply) as (url,seen), redirect_stdout(StringIO()) as output:
            code=main(['--asset',url,'--config',str(cfg),'--results-dir',str(self.root/'results'),'--skip-tool-check','--non-interactive'])
        self.assertEqual(code,0)
        text=output.getvalue()
        for entry in [f'+ {url}/profile.html', '+ JavaScript : app.js', f'+ {url}/no', 'No references found', 'Found  : 3', 'Queued : 3']:
            self.assertIn(entry,text)
        self.assertNotIn('Authorize this origin',text)

    def test_legacy_scope_configuration_is_not_a_bypass(self):
        p=self.root/'old.json'; p.write_text('{"resource_origins":""}')
        self.assertEqual(CollectionPolicy.load(p),CollectionPolicy())
        p.write_text('{"resource_origins":"https://cdn.example.test"}')
        with self.assertRaisesRegex(ValueError,'resource_origins was removed'):
            CollectionPolicy.load(p)

    def test_spa_config_hostnames_and_external_bundles_are_visible_but_not_fetched(self):
        # Same structure as the supplied SPA HTML, using fixture-only hosts.
        body = '''<!doctype html><html><head>
        <link rel="canonical" href="https://app.example.test/">
        <link rel="icon" href="https://media.example.test/favicon.svg">
        <meta property="og:image" content="https://media.example.test/share.jpg">
        <script>const config={"FE_CM_FE_URL":"cm.example.test", "FE_SITE_HOST":"entry.example.test", "FE_SSW_HOST":"app.example.test", "FE_JOIN_API_URL":"https://jobs.example.test/api/vacancies", "FE_CDN_URL":"https://cdn.example.test/build"};
        w.push({event:'gtm.js'}); j.src='https://analytics.example.test/gtm.js?id='+id;</script>
        <script type="module" src="https://cdn.example.test/build/app.js"></script>
        <link rel="stylesheet" href="https://cdn.example.test/build/main.css">
        </head><body><div id="app"></div><noscript><iframe src="https://analytics.example.test/ns.html?id=x"></iframe></noscript></body></html>'''
        calls=[]; real_client=httpx.Client
        def reply(req):
            calls.append(str(req.url))
            return httpx.Response(200,headers={'Content-Type':'text/html'},text=body)
        with patch('techfingerprint.services.collection.transport.http.httpx.Client',side_effect=lambda *a,**kw:real_client(*a,transport=httpx.MockTransport(reply),**kw)):
            folder=self.scan('--asset','https://app.example.test/')
        self.assertEqual(calls,['https://app.example.test/'])
        refs=rows(folder/'logs/artifacts/references.jsonl')
        self.assertEqual({r['hostname'] for r in refs if r['kind']=='hostname'}, {'cm.example.test','entry.example.test','app.example.test'})
        self.assertTrue(all(r['url'] is None and r['decision']=='observe-only' for r in refs if r['kind']=='hostname'))
        for u in ('https://cdn.example.test/build/app.js','https://cdn.example.test/build/main.css','https://jobs.example.test/api/vacancies'):
            self.assertTrue(any(r['url']==u and r['decision']=='outside-origin' for r in refs))
        self.assertFalse(any(r['url']=='https://app.example.test/gtm.js' for r in refs))
