"""Linked dependency isolation; only mock transport, no external requests."""
import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
import httpx
from tests.integration import test_unified as fixtures


class LinkedDependencyTests(TestCase):
    setUp = fixtures.UnifiedTests.setUp
    scan = fixtures.UnifiedTests.scan

    def collect(self, responses, *args):
        requests = []
        real = httpx.Client
        def reply(req):
            url = str(req.url)
            requests.append((url, req.headers.get('cookie', '')))
            self.assertIn(url, responses, f'Unexpected request: {url}')
            return httpx.Response(**responses[url])
        with patch('techfingerprint.services.collection.transport.http.httpx.Client', side_effect=lambda *a, **kw: real(*a, transport=httpx.MockTransport(reply), **kw)):
            folder = self.scan(*args)
        return folder, requests

    @staticmethod
    def html(text, **headers):
        return dict(status_code=200, headers={'Content-Type': 'text/html', **headers}, text=text)

    @staticmethod
    def js(text, **headers):
        return dict(status_code=200, headers={'Content-Type': 'application/javascript', **headers}, text=text)

    def test_linked_child_host_imports_and_explicit_primary_navigation(self):
        main = 'https://example.test/'
        cdn = 'https://cdn.example.test/'
        responses = {
            main: self.html(f'<script src="{cdn}app.js"></script><a href="{cdn}admin">external</a>', **{'Set-Cookie':'fixture=private; Domain=example.test; Path=/; Secure', 'Server':'nginx'}),
            cdn+'app.js': self.js('/* React v18.2.0; /wp-content/plugins/foo/ */ import("./chunk.js"); window.location.href="https://example.test/profile"; window.location.assign("/admin"); const unused="https://cdn.example.test/unused.js";', **{'Server':'unrelated-cdn', 'X-Powered-By':'PHP/9.9'}),
            cdn+'chunk.js': self.js('/* jQuery v3.7.1 */'),
            main+'profile': self.html('<p>profile</p>'),
            main+'admin': self.html('<p>admin</p>'),
        }
        folder, calls = self.collect(responses, '--asset', main)
        # The page's dependency artifacts are fetched; routes discovered in
        # them queue as pages (location.assign("/admin") too); the bundle's
        # own imports stay observations.
        self.assertEqual([u for u,_ in calls], [main, cdn+'app.js', main+'profile', main+'admin'])
        self.assertTrue(all(not c for u,c in calls if u.startswith(cdn)))
        self.assertIn('fixture=private', [c for u,c in calls if u == main+'profile'][0])
        inv = fixtures.rows(folder/'logs/artifacts/inventory.jsonl')
        dep = [a for a in inv if a['role']=='dependency']
        self.assertEqual({a['url'] for a in dep}, {cdn+'app.js'})
        self.assertTrue(all(a['localPath'].startswith('dependencies/') and a['depth']==0 for a in dep))
        refs = fixtures.rows(folder/'logs/artifacts/references.jsonl')
        self.assertTrue(any(r['url']==main+'profile' and r['depth']==1 and r['decision']=='queued' for r in refs))
        self.assertTrue(any(r['url']==cdn+'unused.js' and r['decision']=='outside-origin' for r in refs))
        # The bundle's import hits the default artifact-depth boundary (1):
        # recorded, not fetched.
        self.assertTrue(any(r['url']==cdn+'chunk.js' and r['decision']=='artifact-depth-limit' for r in refs))
        tech = json.loads((folder/'technologies.json').read_text())['technologies']
        names = {t['name'] for t in tech}
        self.assertTrue({'React','nginx'} <= names)
        self.assertFalse({'PHP','WordPress','unrelated-cdn'} & names)
        self.assertTrue(all(t['bindToAsset']['value']==main for t in tech))

    def test_spa_routes_in_dependency_bundle_navigate_on_scanned_origin(self):
        # SPA entry bundle on a CDN declares routes as root-relative strings;
        # the browser resolves them against the application host, so the
        # engine queues them as pages of the scanned origin (depth 1).
        main = 'https://example.test/'
        cdn = 'https://cdn.example.test/entry/assets/index.js'
        responses = {
            main: self.html(f'<script src="{cdn}"></script>'),
            cdn: self.js('r=[{label:"О нас",to:"/company"},{path:"/press/contacts",name:"contacts"}];'),
            main+'company': self.html('<p>about</p>'),
            main+'press/contacts': self.html('<p>contacts</p>'),
        }
        folder, calls = self.collect(responses, '--asset', main)
        # The bundle is fetched, then its routes are navigated as pages;
        # no JS → JS chains are opened for the bundle's own imports.
        self.assertEqual([u for u,_ in calls], [main, cdn, main+'company', main+'press/contacts'])
        refs = fixtures.rows(folder/'logs/artifacts/references.jsonl')
        self.assertTrue(any(r['url']==main+'company' and r['kind']=='navigation' and r['depth']==1 and r['decision']=='queued' for r in refs))
        self.assertTrue(any(r['url']==main+'press/contacts' and r['decision']=='queued' for r in refs))
        tech = json.loads((folder/'technologies.json').read_text())['technologies']
        self.assertTrue(all(t['bindToAsset']['value']==main for t in tech))

    def test_artifact_depth_two_follows_the_next_chain_level(self):
        # --artifact-depth 2: the page's bundle (level 1) and its own import
        # (level 2) are fetched; the import's import hits the boundary.
        main = 'https://example.test/'
        responses = {
            main: self.html('<script src="/app.js"></script>'),
            main+'app.js': self.js('import("./chunk.js"); /* React v18.2.0 */'),
            main+'chunk.js': self.js('import("./deep.js"); /* jQuery v3.7.1 */'),
            main+'deep.js': self.js('/* Vue v3.4.0 */'),
        }
        folder, calls = self.collect(responses, '--asset', main, '--artifact-depth', '2')
        self.assertEqual([u for u,_ in calls], [main, main+'app.js', main+'chunk.js'])
        refs = fixtures.rows(folder/'logs/artifacts/references.jsonl')
        self.assertTrue(any(r['url']==main+'deep.js' and r['decision']=='artifact-depth-limit' for r in refs))
        tech = json.loads((folder/'technologies.json').read_text())['technologies']
        names = {t['name'] for t in tech}
        self.assertIn('jQuery', names)
        self.assertNotIn('Vue', names)
        self.assertTrue(all(t['bindToAsset']['value']==main for t in tech))

    def test_artifact_depth_unlimited_stops_on_seen_and_mutual_imports(self):
        # unlimited: the chain runs until no new artifacts appear. b imports
        # a back (a loop in the code) — the seen-set refuses the refetch and
        # the walk ends by itself; every URL is fetched exactly once.
        main = 'https://example.test/'
        responses = {
            main: self.html('<script src="/a.js"></script>'),
            main+'a.js': self.js('import("./b.js"); /* React v18.2.0 */'),
            main+'b.js': self.js('import("./a.js"); import("./c.js"); /* jQuery v3.7.1 */'),
            main+'c.js': self.js('/* Vue v3.4.0 */'),
        }
        folder, calls = self.collect(responses, '--asset', main, '--artifact-depth', 'unlimited')
        self.assertEqual([u for u,_ in calls], [main, main+'a.js', main+'b.js', main+'c.js'])
        refs = fixtures.rows(folder/'logs/artifacts/references.jsonl')
        self.assertEqual(sum(r['decision']=='duplicate' and r['url']==main+'a.js' for r in refs), 1)
        names = {t['name'] for t in json.loads((folder/'technologies.json').read_text())['technologies']}
        self.assertTrue({'React', 'jQuery', 'Vue.js'} <= names)

    def test_artifact_depth_zero_collects_pages_only(self):
        # 0: page structure without any artifact fetches; references of the
        # page are recorded, scripts are not requested.
        main = 'https://example.test/'
        responses = {
            main: self.html('<script src="/app.js"></script><a href="/about">about</a>'),
            main+'app.js': self.js('/* React v18.2.0 */'),
            main+'about': self.html('<p>about</p>'),
        }
        folder, calls = self.collect(responses, '--asset', main, '--artifact-depth', '0')
        self.assertEqual([u for u,_ in calls], [main, main+'about'])
        refs = fixtures.rows(folder/'logs/artifacts/references.jsonl')
        self.assertTrue(any(r['url']==main+'app.js' and r['decision']=='artifact-depth-limit' for r in refs))

    def test_unrelated_hosts_and_unlinked_subdomain_paths_are_observed_only(self):
        main = 'https://example.test/'
        folder, calls = self.collect({main:self.html('''<script src="https://other.test/app.js"></script>
          <script src="https://cdn.example.test.evil.test/app.js"></script>
          <script src="https://cdn.example.test:8443/app.js"></script>
          <script>const config={"FE_CDN_HOST":"cdn.example.test"}; const path="https://cdn.example.test/guess.js";</script>
          <a href="https://cdn.example.test/admin">admin</a>''')}, '--asset', main)
        self.assertEqual(calls, [(main,'')])
        refs = fixtures.rows(folder/'logs/artifacts/references.jsonl')
        self.assertFalse(any(r['decision'].startswith('queued') for r in refs))

    def test_dependency_html_and_redirect_do_not_expand(self):
        main = 'https://example.test/'
        cdn = 'https://cdn.example.test/'
        responses = {main:self.html(f'<script src="{cdn}html.js"></script><script src="{cdn}redirect.js"></script><a href="/ok">ok</a>'),
                     cdn+'html.js':self.html('<a href="https://example.test/unwanted">x</a><meta name="generator" content="WordPress 9.9">'),
                     cdn+'redirect.js':dict(status_code=302,headers={'Location':'https://other.test/remote.js'}),
                     main+'ok':self.html('ok')}
        folder,calls=self.collect(responses,'--asset',main)
        # Pages first (/ok), then the page's dependency artifacts.
        self.assertEqual([u for u,_ in calls], [main, main+'ok', cdn+'html.js', cdn+'redirect.js'])
        self.assertNotIn('WordPress',(folder/'technologies.json').read_text())
        self.assertTrue(any(r['stopCode']=='redirect_outside_scope' for r in fixtures.rows(folder/'logs/artifacts/http/exchanges.jsonl')))

    def test_point_url_and_zero_depth_still_collect_linked_code(self):
        main='https://example.test/auth'
        cdn='https://cdn.example.test/app.js'
        report=self.root/'recon.json'
        report.write_text(json.dumps({'assets':[{'id':1,'type':'url','value':main}]}))
        responses={main:self.html(f'<script src="{cdn}"></script><a href="/next">next</a>'),cdn:self.js('window.location.href="https://example.test/profile"; /* React v18.2.0 */')}
        folder,calls=self.collect(responses,'--input',str(report),'--depth','5')
        self.assertEqual([u for u,_ in calls],list(responses))
        refs=fixtures.rows(folder/'logs/artifacts/references.jsonl')
        self.assertTrue(any(r['url']=='https://example.test/profile' and r['decision']=='point-url' for r in refs))
        folder,calls=self.collect(responses,'--asset',main,'--depth','0')
        self.assertEqual([u for u,_ in calls],list(responses))

    def test_dependency_server_error_does_not_cancel_primary_queue(self):
        main='https://example.test/'
        cdn='https://cdn.example.test/app.js'
        responses={main:self.html(f'<script src="{cdn}"></script><a href="/ok">ok</a>'),cdn:dict(status_code=500,text='error'),main+'ok':self.html('ok')}
        folder,calls=self.collect(responses,'--asset',main)
        # Pages first (/ok), then the page's dependency artifact.
        self.assertEqual([u for u,_ in calls], [main, main+'ok', cdn])
        self.assertEqual(json.loads((folder/'logs/run.json').read_text())['coverage'],'partial')
