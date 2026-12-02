"""Local end-to-end HTTP session and queue regressions; no public targets."""
import json
from dataclasses import replace
from unittest import TestCase
from tests.integration.test_unified import local_http, rows, UnifiedTests

# Reuse only the test harness, not its test methods.
class SessionRegressions(TestCase):
    setUp = UnifiedTests.setUp
    scan = UnifiedTests.scan

    def statuses(self, folder):
        return [x['status'] for x in rows(folder/'logs/artifacts/http/exchanges.jsonl')]

    def test_same_url_cookie_then_html_js_css_chunk(self):
        def reply(path, headers):
            if path == '/' and 'session=LOCALONLY' not in headers.get('Cookie',''):
                return 307,[('Location','/'),('Set-Cookie','session=LOCALONLY; Path=/; HttpOnly')],b''
            if path == '/':
                return 200,[('Content-Type','text/html')],b'<script src="/app.js"></script><link rel="stylesheet" href="/style.css">'
            if path == '/app.js':
                return 200,[('Content-Type','application/javascript')],b'/* React v18.2.0 */\nimport("./chunk.js");'
            if path == '/style.css':
                return 200,[('Content-Type','text/css')],b'body { color: black; }'
            if path == '/chunk.js':
                return 200,[('Content-Type','application/javascript')],b'/* jQuery JavaScript Library v3.7.1 */'
            return 404,[],b''
        with local_http(reply) as (url,seen): folder=self.scan('--asset',url)
        self.assertEqual(self.statuses(folder),[307,200,200,200])
        self.assertEqual([x[0] for x in seen],['/','/','/app.js','/style.css'])
        self.assertTrue(all('session=LOCALONLY' in c for _,c in seen[1:]))
        self.assertNotIn('LOCALONLY',(folder/'logs/artifacts/http/exchanges.jsonl').read_text())
        self.assertEqual(json.loads((folder/'logs/run.json').read_text())['coverage'],'within-policy')
        names={x['name'] for x in json.loads((folder/'technologies.json').read_text())['technologies']}
        self.assertIn('React', names)
        self.assertNotIn('jQuery', names)

    def test_cookie_rotation_bounded(self):
        counter=iter(range(100))
        with local_http(lambda p,h:(307,[('Location','/'),('Set-Cookie',f'local={next(counter)}; Path=/')],b'')) as (url,seen):
            folder=self.scan('--asset',url,policy=replace(self.policy,max_redirects=3))
        self.assertEqual(len(seen),4)
        self.assertEqual(rows(folder/'logs/artifacts/http/exchanges.jsonl')[-1]['stopCode'],'redirect_limit')

    def test_nonapplicable_cookie_does_not_change_state(self):
        with local_http(lambda p,h:(307,[('Location','/'),('Set-Cookie','local=1; Path=/other')],b'')) as (url,seen):
            folder=self.scan('--asset',url)
        self.assertEqual(len(seen),1)
        self.assertEqual(rows(folder/'logs/artifacts/http/exchanges.jsonl')[-1]['stopCode'],'redirect_loop')

    def test_same_url_without_cookie_stops(self):
        with local_http(lambda p,h:(302,[('Location','/')],b'')) as (url,seen): folder=self.scan('--asset',url)
        self.assertEqual(len(seen),1)
        self.assertEqual(rows(folder/'logs/artifacts/http/exchanges.jsonl')[-1]['stopCode'],'redirect_loop')

    def test_two_step_cookie_change(self):
        def reply(p,h):
            c=h.get('Cookie','')
            if 'local=two' in c: return 200,[('Content-Type','text/html')],b'<p>ok</p>'
            return 307,[('Location','/'),('Set-Cookie','local='+('two' if 'local=one' in c else 'one')+'; Path=/')],b''
        with local_http(reply) as (url,seen): folder=self.scan('--asset',url)
        self.assertEqual(self.statuses(folder),[307,307,200])
        self.assertEqual(len(seen),3)

    def test_429_after_session_transition(self):
        def reply(p,h):
            if h.get('Cookie'): return 429,[('Retry-After','10')],b''
            return 307,[('Location','/'),('Set-Cookie','local=1; Path=/')],b''
        with local_http(reply) as (url,seen): folder=self.scan('--asset',url)
        self.assertEqual(self.statuses(folder),[307,429])
        self.assertEqual(len(seen),2)

    def test_403_after_session_transition(self):
        def reply(p,h):
            if h.get('Cookie'): return 403,[],b''
            return 307,[('Location','/'),('Set-Cookie','local=1; Path=/')],b''
        with local_http(reply) as (url,seen): folder=self.scan('--asset',url)
        self.assertEqual(self.statuses(folder),[307,403])
        self.assertEqual(len(seen),2)

    def test_budget_after_session_transition(self):
        with local_http(lambda p,h:(307,[('Location','/'),('Set-Cookie','local=1; Path=/')],b'')) as (url,seen):
            folder=self.scan('--asset',url,policy=replace(self.policy,max_requests_per_asset=1))
        self.assertEqual(len(seen),1)
        self.assertEqual(json.loads((folder/'logs/run.json').read_text())['coverage'],'partial')

    def test_resource_failures_do_not_discard_queue(self):
        def reply(p,h):
            if p=='/': return 200,[('Content-Type','text/html')],b'<script src="/loop.js"></script><script src="/missing.js"></script><script src="/err.js"></script><script src="/good.js"></script>'
            if p=='/loop.js': return 307,[('Location','/loop.js')],b''
            if p=='/missing.js': return 404,[],b''
            if p=='/err.js': return 410,[],b''
            return 200,[('Content-Type','application/javascript')],b'/* React v18.2.0 */'
        with local_http(reply) as (url,seen): folder=self.scan('--asset',url)
        self.assertEqual(self.statuses(folder),[200,307,404,410,200])
        self.assertIn('React',(folder/'technologies.json').read_text())

    def test_outside_origin_cookie_redirect(self):
        with local_http(lambda p,h:(200,[],b'outside')) as (other,other_seen):
            with local_http(lambda p,h:(307,[('Location',other),('Set-Cookie','local=1; Path=/')],b'')) as (url,seen): folder=self.scan('--asset',url)
        self.assertFalse(other_seen)
        self.assertEqual(len(seen),1)
        self.assertEqual(rows(folder/'logs/artifacts/http/exchanges.jsonl')[-1]['stopCode'],'redirect_outside_scope')

# Avoid importing an additional TestCase into unittest discovery.
del UnifiedTests
