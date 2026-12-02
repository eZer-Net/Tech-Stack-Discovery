"""Page-depth and dependency queue regressions. Local servers or in-memory transports only."""
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch
import httpx
from tests.integration.test_unified import local_http, rows, UnifiedTests
from techfingerprint.cli import parse_depth
from techfingerprint.shared.models import AssetRecord
from techfingerprint.shared.models import ServiceEndpoint
from techfingerprint.services.scope.policy import ScopeManager


def html(body, status=200, headers=()):
    return status, [('Content-Type', 'text/html'), *headers], body.encode()


def js(body):
    return 200, [('Content-Type', 'application/javascript')], body.encode()


class NavigationRegressions(TestCase):
    setUp = UnifiedTests.setUp
    scan = UnifiedTests.scan

    def run_data(self, folder):
        return json.loads((folder / 'logs/run.json').read_text())

    def refs(self, folder):
        return rows(folder / 'logs/artifacts/references.jsonl')

    def test_https_upgrade_reuses_already_collected_target(self):
        calls = []
        real_client = httpx.Client
        def reply(req):
            calls.append(str(req.url))
            if req.url.scheme == 'http':
                return httpx.Response(301, headers={'Location':'https://example.test/'})
            return httpx.Response(200, headers={'Content-Type':'text/html'}, content=b'<p>home</p>')
        def factory(*args, **kwargs):
            return real_client(*args, transport=httpx.MockTransport(reply), **kwargs)
        with patch('techfingerprint.services.collection.transport.http.httpx.Client', side_effect=factory):
            folder = self.scan('--asset', 'example.test')
        self.assertEqual(calls, ['https://example.test/', 'http://example.test/'])
        logs = rows(folder / 'logs/artifacts/http/exchanges.jsonl')
        self.assertTrue(logs[-1]['redirectReused'])
        self.assertIsNone(logs[-1]['stopCode'])
        self.assertEqual(self.run_data(folder)['coverage'], 'within-policy')

    def test_combined_cookie_same_host_and_http_redirect_flow(self):
        # Reproduce the shape of the observed incident, with fictional hosts and data.
        calls = []
        real_client = httpx.Client
        def reply(req):
            u = str(req.url)
            cookie = req.headers.get('cookie', '')
            calls.append((u,cookie))
            if u == 'http://example.test/':
                return httpx.Response(301,headers={'Location':'https://example.test/'})
            if u == 'https://example.test/' and not cookie:
                return httpx.Response(307,headers={'Location':'/','Set-Cookie':'fixture=ok; Path=/; Secure'})
            if u == 'https://example.test/':
                return httpx.Response(200,headers={'Content-Type':'text/html','Server':'nginx'},content=b'<script src="https://example.test/app.js"></script><link rel="stylesheet" href="https://example.test/main.css"><a href="/auth">Auth</a><script src="https://cdn.example.test/external.js"></script>')
            if u == 'https://example.test/app.js':
                return httpx.Response(200,headers={'Content-Type':'application/javascript','Server':'nginx'},content=b'import("./chunk.js"); /* React v18.2.0 */')
            if u == 'https://example.test/chunk.js':
                return httpx.Response(200,headers={'Content-Type':'application/javascript'},content=b'/* jQuery v3.7.1 */')
            if u == 'https://example.test/main.css':
                return httpx.Response(200,headers={'Content-Type':'text/css'},content=b'body{}')
            if u == 'https://example.test/auth':
                return httpx.Response(200,headers={'Content-Type':'text/html'},content=b'<p>auth page</p>')
            if u == 'https://cdn.example.test/external.js':
                return httpx.Response(200,headers={'Content-Type':'application/javascript','Server':'unrelated-cdn'},content=b'/* Bootstrap v5.3.0 */')
            self.fail(f'Unexpected mock request: {u}')
        with patch('techfingerprint.services.collection.transport.http.httpx.Client',side_effect=lambda *a,**kw:real_client(*a,transport=httpx.MockTransport(reply),**kw)):
            folder=self.scan('--asset','example.test')
        self.assertEqual(len(calls),7)
        self.assertEqual(calls[:2],[('https://example.test/',''),('https://example.test/','fixture=ok')])
        self.assertEqual([(u,c) for u,c in calls if 'cdn.example.test' in u],[('https://cdn.example.test/external.js','')])
        self.assertEqual(calls[-1][0],'http://example.test/')
        log=rows(folder/'logs/artifacts/http/exchanges.jsonl')
        self.assertTrue(log[-1]['redirectReused'])
        self.assertIsNone(log[-1]['stopCode'])
        self.assertEqual(self.run_data(folder)['coverage'],'within-policy')
        names={t['name'] for t in json.loads((folder/'technologies.json').read_text())['technologies']}
        self.assertTrue({'React','nginx','Bootstrap'} <= names)
        self.assertNotIn('unrelated-cdn',names)

    def test_upgrade_from_explicit_http_seed(self):
        real_client = httpx.Client
        calls = []
        def reply(req):
            calls.append(str(req.url))
            if req.url.scheme == 'http':
                return httpx.Response(301, headers={'Location':'https://example.test/'})
            return httpx.Response(200, headers={'Content-Type':'text/html'}, content=b'<p>home</p>')
        with patch('techfingerprint.services.collection.transport.http.httpx.Client', side_effect=lambda *a, **kw:real_client(*a, transport=httpx.MockTransport(reply), **kw)):
            folder = self.scan('--asset', 'http://example.test/')
        self.assertEqual(calls, ['http://example.test/', 'https://example.test/'])
        self.assertEqual(self.run_data(folder)['coverage'], 'within-policy')

    def test_page_zero_still_collects_page_artifacts(self):
        def reply(p,h):
            if p=='/': return html('<a href="/next">Next</a><script src="/app.js"></script><link rel="stylesheet" href="/style.css">')
            if p=='/app.js': return js('import("chunk.js"); /* React v18.2.0 */')
            if p=='/chunk.js': return js('import("./deep.js");')
            if p=='/deep.js': return js('/* jQuery v3.7.1 */')
            if p=='/style.css': return 200,[('Content-Type','text/css')],b'@import "more.css";'
            if p=='/more.css': return 200,[('Content-Type','text/css')],b'body{}'
            return 404,[],b''
        with local_http(reply) as (url,seen):
            folder=self.scan('--asset',url,'--depth','0')
        # Depth 0 collects the page and its own artifacts; a fetched
        # artifact's imports (chunk.js, more.css) stay observations.
        self.assertEqual({p for p,_ in seen},{'/','/app.js','/style.css'})
        self.assertTrue(all(a['depth']==0 for a in rows(folder/'logs/artifacts/inventory.jsonl')))
        self.assertTrue(any(r['url'].endswith('/next') and r['decision']=='depth-limit' for r in self.refs(folder)))
        self.assertTrue(all(r['decision']=='artifact-depth-limit' for r in self.refs(folder) if r['url'].endswith(('/chunk.js','/more.css'))))
        self.assertIn('React',(folder/'technologies.json').read_text())

    def test_default_five_page_transitions(self):
        def reply(p,h):
            n=int(p.strip('/') or '0')
            return html(f'<a href="/{n+1}">next</a>')
        with local_http(reply) as (url,seen):
            folder=self.scan('--asset',url)
        self.assertEqual([p for p,_ in seen],['/','/1','/2','/3','/4','/5'])
        self.assertEqual(self.run_data(folder)['settings']['max_depth'],5)

    def test_unlimited_page_depth_is_independent_of_budget(self):
        def reply(p,h):
            n=int(p.strip('/') or '0')
            return html(f'<a href="/{n+1}">next</a>') if n<7 else html('<p>end</p>')
        with local_http(reply) as (url,seen):
            folder=self.scan('--asset',url,'--depth','unlimited')
        self.assertEqual(len(seen),8)
        self.assertEqual(self.run_data(folder)['settings']['max_depth'],-1)
        self.assertEqual(self.run_data(folder)['coverage'],'within-policy')
        self.assertEqual(parse_depth('0'),0)
        with self.assertRaises(ValueError): parse_depth('-1')

    def test_denied_pages_bodies_still_expand_and_queue(self):
        def reply(p,h):
            if p=='/': return html('<a href="/denied">denied</a><a href="/public">public</a>')
            if p=='/denied': return html('<a href="/denied">again</a><a href="/login">login</a>',403)
            if p=='/login': return html('<a href="/help">help</a>',401)
            return html('<p>accessible</p>')
        with local_http(reply) as (url,seen): folder=self.scan('--asset',url)
        self.assertEqual([p for p,_ in seen],['/','/denied','/public','/login','/help'])
        self.assertEqual(self.run_data(folder)['coverage'],'partial')
        self.assertEqual([r['status'] for r in rows(folder/'logs/artifacts/http/exchanges.jsonl')],[200,403,200,401,200])
        self.assertTrue(any(r['url'].endswith('/login') and r['decision']=='queued' for r in self.refs(folder)))

    def test_server_error_body_analyzed_and_queue_continues(self):
        def reply(p,h):
            if p=='/': return html('<a href="/error">error</a><a href="/public">public</a>')
            if p=='/error': return html('error',500)
            return html('<p>accessible</p>')
        with local_http(reply) as (url,seen): folder=self.scan('--asset',url)
        self.assertEqual([p for p,_ in seen],['/','/error','/public'])
        self.assertEqual(rows(folder/'logs/artifacts/http/exchanges.jsonl')[-1]['stopCode'],None)
        self.assertEqual(self.run_data(folder)['coverage'],'partial')
        inv=rows(folder/'logs/artifacts/inventory.jsonl')
        self.assertTrue(any(a['statusCode']==500 and a['complete'] for a in inv))

    def test_external_port_not_requested_or_analyzed(self):
        def cdn(p,h):
            if p=='/app.js': return js('import("./chunk.js"); /* React v18.2.0 */')
            if p=='/chunk.js': return js('/* jQuery v3.7.1 */')
            return html('not requested')
        with local_http(cdn) as (other,other_seen):
            with local_http(lambda p,h:html(f'<script src="{other}/app.js"></script><a href="{other}/unrelated">outside</a>',headers=[('Set-Cookie','local=secret; Path=/')])) as (url,seen):
                folder=self.scan('--asset',url)
        self.assertFalse(other_seen)
        self.assertTrue(all(not cookie for _,cookie in other_seen))
        tech=json.loads((folder/'technologies.json').read_text())['technologies']
        self.assertFalse({'React','jQuery'} & {t['name'] for t in tech})
        self.assertTrue(any(r['url'].endswith('/unrelated') and r['decision']=='outside-origin' for r in self.refs(folder)))

    def test_unapproved_dependencies_logged_and_never_requested(self):
        with local_http(lambda p,h:js('/* React v18.2.0 */')) as (other,other_seen):
            with local_http(lambda p,h:html(f'<script src="{other}/app.js"></script>')) as (url,seen): folder=self.scan('--asset',url)
        self.assertFalse(other_seen)
        self.assertEqual(self.run_data(folder)['coverage'],'within-policy')
        self.assertTrue(any(r['decision']=='outside-origin' for r in self.refs(folder)))

    def test_fragment_and_redirect_target_deduplication(self):
        def reply(p,h):
            if p=='/': return html('<a href="/a#first">one</a><a href="/a#second">two</a><a href="/alias">alias</a>')
            if p=='/alias': return 302,[('Location','/a')],b''
            return html('page')
        with local_http(reply) as (url,seen): folder=self.scan('--asset',url)
        self.assertEqual([p for p,_ in seen],['/','/a','/alias'])
        self.assertTrue(rows(folder/'logs/artifacts/http/exchanges.jsonl')[-1]['redirectReused'])


del UnifiedTests
