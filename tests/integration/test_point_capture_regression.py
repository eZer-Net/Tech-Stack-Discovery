"""Point URL, explicit redirect decisions and offline catalog regression tests."""
from contextlib import redirect_stdout
from dataclasses import asdict
from io import StringIO
import json
from unittest import TestCase
from unittest.mock import patch
import httpx
from tests.integration import test_unified as fixtures
from tests.regression.test_navigation_regression import html, js
from techfingerprint.cli import main


class PointCaptureRegressions(TestCase):
    setUp = fixtures.UnifiedTests.setUp
    scan = fixtures.UnifiedTests.scan

    def test_recon_url_is_point_inspection_with_static_dependencies(self):
        def reply(p, h):
            if p == '/entry':
                return html('<a href="/other">other</a><iframe src="/frame"></iframe><script src="/app.js"></script>')
            if p == '/app.js':
                return js('import("./chunk.js"); window.location="/other2";')
            if p == '/chunk.js':
                return js('/* jQuery v3.7.1 */')
            raise AssertionError(f'unexpected request {p}')
        with fixtures.local_http(reply) as (url, seen):
            recon = self.root / 'recon.json'
            recon.write_text(json.dumps({'assets': [{'id': 21, 'type': 'url', 'value': url+'/entry'}]}))
            folder = self.scan('--input', str(recon), '--depth', 'unlimited')
        self.assertEqual([p for p, _ in seen], ['/entry', '/app.js'])
        refs = fixtures.rows(folder/'logs/artifacts/references.jsonl')
        self.assertEqual(sum(r['decision'] == 'point-url' for r in refs), 3)
        self.assertTrue(any(r['url'].endswith('/chunk.js') and r['decision'] == 'artifact-depth-limit' for r in refs))
        self.assertEqual(json.loads((folder/'logs/run.json').read_text())['coverage'], 'within-policy')

    def test_recon_url_follows_ordinary_redirect(self):
        def reply(p, h):
            if p == '/entry':
                return 301, [('Location', '/landing')], b''
            if p == '/landing':
                return html('<a href="/other">other</a>')
            raise AssertionError('unrequested route')
        with fixtures.local_http(reply) as (url, seen):
            recon = self.root/'recon.json'
            recon.write_text(json.dumps({'assets':[{'id': 21, 'type':'url','value':url+'/entry'}]}))
            folder = self.scan('--input',str(recon))
        self.assertEqual([p for p,_ in seen], ['/entry','/landing'])
        self.assertEqual(fixtures.rows(folder/'logs/artifacts/http/exchanges.jsonl')[0]['redirectAction'],'follow')

    def test_redirect_reused_console_and_log(self):
        calls=[]
        client=httpx.Client
        def reply(req):
            calls.append(str(req.url))
            if req.url.scheme=='http':
                return httpx.Response(301,headers={'Location':'https://example.test/'})
            return httpx.Response(200,headers={'Content-Type':'text/html'},content=b'<p>home</p>')
        cfg=self.root/'policy.json'; cfg.write_text(json.dumps(asdict(self.policy)))
        with patch('techfingerprint.services.collection.transport.http.httpx.Client',side_effect=lambda *a,**kw:client(*a,transport=httpx.MockTransport(reply),**kw)), redirect_stdout(StringIO()) as output:
            code=main(['--asset','example.test','--config',str(cfg),'--results-dir',str(self.root/'results'),'--skip-tool-check','--non-interactive'])
        self.assertEqual(code,0)
        self.assertEqual(calls,['https://example.test/','http://example.test/'])
        self.assertIn('To   : https://example.test/ [reused]',output.getvalue())
        folder=next((self.root/'results').iterdir())
        row=fixtures.rows(folder/'logs/artifacts/http/exchanges.jsonl')[-1]
        self.assertTrue(row['redirectReused']); self.assertEqual(row['redirectAction'],'reused')

    def test_redirect_to_previously_collected_target_is_reused(self):
        def reply(p,h):
            if p=='/': return html('<a href="/missing">missing</a><a href="/alias">alias</a>')
            if p=='/missing': return html('missing',404)
            if p=='/alias': return 302,[('Location','/missing')],b''
            raise AssertionError(p)
        with fixtures.local_http(reply) as (url,seen): folder=self.scan('--asset',url)
        self.assertEqual([p for p,_ in seen],['/','/missing','/alias'])
        row=fixtures.rows(folder/'logs/artifacts/http/exchanges.jsonl')[-1]
        self.assertTrue(row['redirectReused']); self.assertEqual(row['redirectAction'],'reused')

    def test_har_catalog_matches_observations_only(self):
        def entry(url,status,method='GET'):
            return {'request':{'url':url,'method':method},'response':{'status':status,'headers':[],'content':{'mimeType':'text/html','text':'<p>captured</p>'}}}
        har=self.root/'capture.har'; har.write_text(json.dumps({'log':{'entries':[
            entry('https://example.test/shop?session=PRIVATE',200),entry('https://example.test/shop',302),
            entry('https://example.test/missing',404),entry('https://else.test/profile',200),entry('https://example.test/action',200,'POST')
        ]}}))
        catalog=self.root/'paths.txt'; catalog.write_text('# fixture\nshop\n/shop\nmissing\nprofile\nunknown\nhttps://else.test/\nfoo?secret=1\n*\n')
        with patch('httpx.Client',side_effect=AssertionError('network used')):
            folder=self.scan('--har',str(har),'--har-origin','https://example.test','--path-catalog',str(catalog))
        root=folder/'logs/artifacts'; report=json.loads((root/'path-catalog-matches.json').read_text())
        self.assertEqual(report['networkRequests'],0); self.assertEqual(report['distinctCapturedPaths'],3)
        self.assertEqual(report['catalogEntries'],4); self.assertEqual(report['matchedPaths'],2)
        self.assertEqual({r['path']:r['successfulResponseObserved'] for r in report['matches']},{'/shop':True,'/missing':False})
        rows=fixtures.rows(root/'captured-requests.jsonl')
        self.assertEqual(len(rows),4); self.assertTrue(rows[0]['queryPresent']); self.assertEqual(rows[-1]['method'],'POST')
        self.assertNotIn('PRIVATE',(root/'captured-requests.jsonl').read_text())

    def test_catalog_cannot_be_used_to_generate_live_requests(self):
        path=self.root/'paths.txt'; path.write_text('shop\n')
        with patch('httpx.Client',side_effect=AssertionError('network used')), redirect_stdout(StringIO()) as output:
            code=main(['--asset','https://example.test/','--path-catalog',str(path),'--non-interactive'])
        self.assertEqual(code,2); self.assertIn('only available for offline HAR',output.getvalue())
