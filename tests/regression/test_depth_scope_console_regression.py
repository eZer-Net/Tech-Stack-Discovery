"""Regressions for the two independent depths, console navigation blocks,
artifact soft-404 (HTML catch-all) handling, scope attribution and probing
discipline. Local servers and in-memory transports only; no external requests."""
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from unittest.mock import patch
import httpx

from techfingerprint.cli import main
from techfingerprint.infrastructure.configuration.settings import CollectionPolicy
from tests.integration.test_unified import local_http, rows


def html(body, status=200, headers=()):
    return status, [('Content-Type', 'text/html'), *headers], body.encode()


def js(body, mime='application/javascript'):
    return 200, [('Content-Type', mime)], body.encode()


def source_map(sources, contents=None):
    doc = {'version': 3, 'sources': sources, 'mappings': 'AAAA'}
    if contents is not None:
        doc['sourcesContent'] = contents
    return json.dumps(doc).encode()


class DepthScopeConsoleRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root = Path(self.tmp.name)
        self.policy = replace(CollectionPolicy(), pause_seconds=0, read_timeout=2, connect_timeout=2, offline_tools=False, websocket_read_timeout=1)

    def scan(self, *args, policy=None, keep_output=False):
        cfg = self.root/'settings.json'; cfg.write_text(json.dumps(asdict(policy or self.policy)))
        out = self.root/'results'
        before = set(out.iterdir()) if out.exists() else set()
        output = StringIO()
        with redirect_stdout(output):
            code = main([*args, '--config', str(cfg), '--results-dir', str(out), '--skip-tool-check', '--non-interactive'])
        self.assertEqual(code, 0)
        created = set(out.iterdir())-before
        self.assertEqual(len(created), 1)
        folder = created.pop()
        return (folder, output.getvalue()) if keep_output else (folder, None)

    def scan_mock(self, responses, *args, policy=None, keep_output=False):
        """Scan against an in-memory transport (any URL, including subdomains)."""
        real = httpx.Client
        seen = []
        def reply(req):
            url = str(req.url)
            seen.append(url)
            self.assertIn(url, responses, f'Unexpected request: {url}')
            spec = responses[url]
            return httpx.Response(status_code=spec[0], headers=spec[1], content=spec[2])
        with patch('techfingerprint.services.collection.transport.http.httpx.Client',
                   side_effect=lambda *a, **kw: real(*a, transport=httpx.MockTransport(reply), **kw)):
            folder, text = self.scan(*args, policy=policy, keep_output=True)
        return (folder, text, seen) if keep_output else (folder, text, seen)

    def run_json(self, folder):
        return json.loads((folder/'logs/run.json').read_text())

    def refs(self, folder):
        return rows(folder/'logs/artifacts/references.jsonl')

    def inventory(self, folder):
        return rows(folder/'logs/artifacts/inventory.jsonl')

    @staticmethod
    def base(url):
        return url if url.endswith('/') else url + '/'

    # ------------------------------------------------------------- depth model

    def test_page_depth_and_artifact_depth_are_independent(self):
        """--depth 1 --artifact-depth 2: page navigation stops at depth 1 while
        the artifact chain still runs two levels (page → app.js → app.js.map,
        the map mislabeled binary/octet-stream by the static host)."""
        def reply(p, h):
            if p == '/':
                return html('<script src="/assets/app.js"></script><a href="/press/brands/tb/">tb</a>')
            if p == '/assets/app.js':
                return js('console.log("app");\n//# sourceMappingURL=/assets/app.js.map\n')
            if p == '/assets/app.js.map':
                return 200, [('Content-Type', 'binary/octet-stream')], source_map(
                    ['webpack://app/src/index.js'],
                    ["import Spinner from 'spin.js/spin.js'; /* Swiper 6.8.1 */ core-js@3.4.1"])
            if p == '/press/brands/tb/':
                return html('<a href="/press/brands/tb/deep/">deeper</a>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder, _ = self.scan('--asset', url, '--depth', '1', '--artifact-depth', '2')
        base = self.base(url)
        paths = {p for p, _ in seen}
        # Pages: only depth 1 (/press/brands/tb/) — the deeper page is out.
        self.assertNotIn('/press/brands/tb/deep/', paths)
        # Artifact chain: the page's bundle AND its source map were fetched.
        self.assertIn('/assets/app.js', paths)
        self.assertIn('/assets/app.js.map', paths)
        inv = self.inventory(folder)
        self.assertTrue(any(a['type'] == 'source-maps' and a['url'] == base + 'assets/app.js.map' for a in inv))
        self.assertTrue(any(a['type'] == 'extracted-sources' for a in inv))
        tech = json.loads((folder/'technologies.json').read_text())['technologies']
        names = {t['name']: t for t in tech}
        self.assertEqual(names['core-js'].get('version'), '3.4.1')
        self.assertEqual(names['Swiper'].get('version'), '6.8.1')
        self.assertIn('Spin.js', names)

    def test_artifact_chain_hits_boundary_by_default(self):
        """Default artifact-depth 1: the page's own bundle is fetched, its
        source map is recorded as artifact-depth-limit, never requested."""
        def reply(p, h):
            if p == '/':
                return html('<script src="/assets/app.js"></script>')
            if p == '/assets/app.js':
                return js('//# sourceMappingURL=/assets/app.js.map\n')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder, _ = self.scan('--asset', url)
        self.assertNotIn('/assets/app.js.map', {p for p, _ in seen})
        self.assertTrue(any(r['url'] == self.base(url) + 'assets/app.js.map' and r['decision'] == 'artifact-depth-limit'
                            for r in self.refs(folder)))

    def test_shorter_chain_found_later_wins(self):
        """/x is linked directly from the seed (depth 1) and also reached
        through /mid/ (depth 2): the shorter chain wins — /x is fetched once,
        as a depth-1 page, and the longer chain's reference is a duplicate."""
        def reply(p, h):
            if p == '/':
                return html('<a href="/mid/">mid</a><a href="/x">direct to x</a>')
            if p == '/mid/':
                return html('<a href="/x">to x</a>')
            if p == '/x':
                return html('<p>page x</p>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder, text = self.scan('--asset', url, keep_output=True)
        base = self.base(url)
        self.assertEqual([p for p, _ in seen].count('/x'), 1)
        x = [a for a in self.inventory(folder) if a['url'] == base + 'x']
        self.assertEqual(len(x), 1)
        self.assertEqual(x[0]['depth'], 1)
        self.assertIn(f'┌─[ {base}x ]\n    │\n    │  Depth : 1', text)
        refs = self.refs(folder)
        self.assertTrue(any(r['url'] == base + 'x' and r['depth'] == 1 and r['decision'] == 'queued' for r in refs))
        self.assertTrue(any(r['url'] == base + 'x' and r['depth'] == 2 and r['decision'] == 'duplicate' for r in refs))

    def test_page_cycles_terminate_and_fetch_each_page_once(self):
        """A link cycle (/a → /b → /a) terminates through the seen-set: every
        page is fetched exactly once and the console never blocks on it."""
        def reply(p, h):
            if p == '/':
                return html('<a href="/a">a</a>')
            if p == '/a':
                return html('<a href="/b">b</a>')
            if p == '/b':
                return html('<a href="/a">back</a>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder, text = self.scan('--asset', url, '--depth', '5', keep_output=True)
        base = self.base(url)
        self.assertEqual([p for p, _ in seen].count('/a'), 1)
        self.assertEqual([p for p, _ in seen].count('/b'), 1)
        self.assertIn(f'┌─[ {base}a ]', text)
        self.assertIn(f'┌─[ {base}b ]', text)

    def test_console_depths_are_breadth_first_and_monotonic(self):
        """Page blocks print in BFS order and their Depth values never
        decrease within the run."""
        def reply(p, h):
            if p == '/':
                return html('<a href="/d1a">a</a><a href="/d1b">b</a>')
            if p == '/d1a':
                return html('<a href="/d2a">deep a</a>')
            if p == '/d1b':
                return html('<a href="/d2b">deep b</a>')
            if p in ('/d2a', '/d2b'):
                return html('<p>leaf</p>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder, text = self.scan('--asset', url, '--depth', '2', keep_output=True)
        depths = [int(line.split(':')[1].split('/')[0]) for line in text.splitlines()
                  if line.startswith('    │  Depth :')]
        self.assertEqual(depths, sorted(depths))
        self.assertEqual(depths.count(0), 1)   # the seed page
        self.assertEqual(depths.count(1), 2)   # /d1a, /d1b
        self.assertEqual(depths.count(2), 2)   # /d2a, /d2b

    # ------------------------------------------------- catch-all / soft-404

    def test_catch_all_artifact_answers_are_silent_soft404s(self):
        """A stylesheet URL answered 200 text/html (SPA shell) is stored as an
        artifact, never printed as a page, not expanded (its own refs stay
        unqueued), not counted as navigation and recorded as a soft-404."""
        shell = b'<html><body><div id="app"></div><script src="/catchall-bundle.js"></script></body></html>'
        def reply(p, h):
            if p == '/':
                return html('<link rel="stylesheet" href="/assets/site.css"><a href="/real">real</a>')
            if p == '/assets/site.css':
                return 200, [('Content-Type', 'text/html')], shell
            if p == '/real':
                return html('<p>real page</p>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder, text = self.scan('--asset', url, '--depth', '1', keep_output=True)
        base = self.base(url)
        paths = {p for p, _ in seen}
        self.assertIn('/assets/site.css', paths)          # collected silently
        self.assertIn('/real', paths)                     # ordinary navigation
        self.assertNotIn('/catchall-bundle.js', paths)    # catch-all not expanded
        # The console shows only real page navigation.
        self.assertNotIn(f'┌─[ {base}assets/site.css ]', text)
        self.assertIn(f'┌─[ {base}real ]\n    │\n    │  Depth : 1', text)
        self.assertNotIn('catchall-bundle.js', text)
        inv = self.inventory(folder)
        css = [a for a in inv if a['url'] == base + 'assets/site.css']
        self.assertEqual(len(css), 1)
        self.assertEqual(css[0]['type'], 'html')          # stored, not re-classified
        refs = self.refs(folder)
        self.assertFalse(any(r['url'] == base + 'catchall-bundle.js' and r['decision'] == 'queued' for r in refs))
        run = self.run_json(folder)['assets'][0]
        self.assertEqual(run['pathProbe'].get('soft404_responses'), 1)
        self.assertIn('artifact URL answered with an HTML catch-all page; not expanded', run['reasons'])

    def test_identical_body_pages_stay_navigable(self):
        """Byte-identical real pages (/a, /b, /c) are navigated normally:
        catch-all detection is scoped to artifact fetches, never to pages."""
        def reply(p, h):
            if p == '/':
                return html('<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>')
            return html('<p>page</p>')
        with local_http(reply) as (url, seen):
            folder, _ = self.scan('--asset', url, '--depth', '1')
        self.assertEqual({p for p, _ in seen}, {'/', '/a', '/b', '/c'})

    def test_error_artifact_404_never_prints_as_page(self):
        """A missing script answering 404 with an HTML body is collected
        silently; the console shows no block for it."""
        def reply(p, h):
            if p == '/':
                return html('<script src="/missing.js"></script><a href="/ok">ok</a>')
            if p == '/ok':
                return html('<p>ok</p>')
            return 404, [('Content-Type', 'text/html')], b'<html><body>404</body></html>'
        with local_http(reply) as (url, seen):
            folder, text = self.scan('--asset', url, keep_output=True)
        base = self.base(url)
        self.assertIn('/missing.js', {p for p, _ in seen})
        self.assertNotIn(f'┌─[ {base}missing.js ]', text)
        self.assertIn(f'┌─[ {base}ok ]\n    │\n    │  Depth : 1', text)

    # ------------------------------------------------ file URLs are artifacts

    def test_navigation_literal_to_file_url_never_prints_a_page_block(self):
        """A source-qualified .js literal in a page ("location.href=...") is an
        artifact, not a page: when the origin answers with the SPA shell
        (HTML 200) it is stored as a soft-404, never expanded, and the
        console shows no block for it — the client sees URLs (pages) only."""
        shell = b'<html><body><div id="app"></div></body></html>'
        def reply(p, h):
            host = h.get('Host', '127.0.0.1')
            if p == '/':
                return html(f'<a href="/shop/">shop</a>'
                            f'<script>location.href="http://{host}/assets/ProductList-3F2K8HUW.js";</script>')
            if p == '/shop/':
                return html('<p>shop</p>')
            return 200, [('Content-Type', 'text/html')], shell  # /assets/* catch-all
        with local_http(reply) as (url, seen):
            folder, text = self.scan('--asset', url, keep_output=True)
        base = self.base(url)
        chunk = base + 'assets/ProductList-3F2K8HUW.js'
        self.assertIn('/assets/ProductList-3F2K8HUW.js', {p for p, _ in seen})  # collected
        self.assertNotIn(f'┌─[ {chunk} ]', text)                                # never a page block
        self.assertNotIn('ProductList-3F2K8HUW.js ]', text)
        self.assertIn(f'┌─[ {base}shop/ ]\n    │\n    │  Depth : 1', text)                  # real navigation
        # The reference stays listed inside the page block as an artifact...
        self.assertIn(f'+ JavaScript : ProductList-3F2K8HUW.js', text)
        # ...and the HTML shell answer is a soft-404, not a navigation page.
        run = self.run_json(folder)['assets'][0]
        self.assertEqual(run['pathProbe'].get('soft404_responses'), 1)
        self.assertIn('artifact URL answered with an HTML catch-all page; not expanded', run['reasons'])
        self.assertFalse(any(r['url'] == chunk and r['decision'] == 'queued-dependency' for r in self.refs(folder)))

    def test_rebound_route_to_file_path_is_observed_never_fetched(self):
        """A router entry pointing at a bundle path ("/assets/list.js") inside
        a dependency-host bundle is re-bound to the scanned origin; as a
        static file URL it stays an observation in references.jsonl — it is
        never requested and never prints a console block."""
        main = 'https://site.test/'
        responses = {
            main: html('<script src="https://static.site.test/app.js"></script><a href="/ok">ok</a>'),
            main + 'ok': html('<p>ok</p>'),
            'https://static.site.test/app.js': js('let router={to:"/assets/list.js"};'),
        }
        folder, text, seen = self.scan_mock(responses, '--asset', main, keep_output=True)
        self.assertNotIn('https://site.test/assets/list.js', seen)   # never requested
        self.assertNotIn('assets/list.js ]', text)                   # no console block
        self.assertIn(f'┌─[ {main}ok ]\n    │\n    │  Depth : 1', text)
        refs = self.refs(folder)
        self.assertTrue(any(r['url'] == 'https://site.test/assets/list.js'
                            and r['decision'] == 'observe-only' for r in refs))


    def test_subdependency_client_evidence_binds_to_main_asset(self):
        """A linked subdomain bundle and its octet-stream source map provide
        client-side library evidence for the main asset; the dependency
        server's own headers (PHP) are never attributed to it."""
        main = 'https://example.test/'
        cdn = 'https://cdn.example.test/assets/app.js'
        responses = {
            main: html('<script src="https://cdn.example.test/assets/app.js"></script><a href="/ok">ok</a>'),
            main + 'ok': html('<p>ok</p>'),
            cdn: (200, [('Content-Type', 'application/javascript'), ('Server', 'PHP/9.9')],
                  b'/* @sentry/internals */ raven-js captured; core-js@3.4.1;\n//# sourceMappingURL=/assets/app.js.map\n'),
            'https://cdn.example.test/assets/app.js.map':
                (200, [('Content-Type', 'binary/octet-stream')], source_map(
                    ['webpack://app/src/swiper.js'], ['/* Swiper 6.8.1 */ new Spinner(); spin.js'])),
        }
        folder, text, seen = self.scan_mock(responses, '--asset', main, '--artifact-depth', '2')
        self.assertIn(cdn, seen)
        self.assertIn('https://cdn.example.test/assets/app.js.map', seen)
        tech = json.loads((folder/'technologies.json').read_text())
        names = {t['name']: t for t in tech['technologies']}
        # Client-side evidence from the linked dependency is attributed...
        self.assertIn('Sentry', names)
        self.assertEqual(names['core-js'].get('version'), '3.4.1')
        self.assertEqual(names['Swiper'].get('version'), '6.8.1')
        self.assertTrue(all(t['bindToAsset']['value'] == main for t in tech['technologies']))
        # ...while the dependency's server headers are not.
        self.assertNotIn('PHP', names)

    def test_wordlist_probing_never_targets_linked_subdomains(self):
        """Dictionary probing is an origin-scoped fallback: a linked subdomain
        dependency is fetched, but the wordlist is applied only to the scanned
        origin."""
        wordlist = self.root/'words.txt'
        wordlist.write_text('admin/\napi/\nbackup/\n')
        policy = replace(self.policy, path_probe_enabled=True, path_probe_wordlist=str(wordlist),
                         path_probe_per_page=3, max_depth=2)
        main = 'http://example.test/'
        cdn = 'http://cdn.example.test/assets/app.js'
        responses = {
            main: html('<script src="http://cdn.example.test/assets/app.js"></script>'),
            main + 'robots.txt': (404, [], b''),
            main + 'admin/': (404, [], b''),
            main + 'api/': (404, [], b''),
            main + 'backup/': (404, [], b''),
            cdn: js('/* React v18.2.0 */'),
        }
        folder, text, seen = self.scan_mock(responses, '--asset', main, policy=policy)
        self.assertIn(cdn, seen)
        subdomain_probes = [u for u in seen if u.startswith('http://cdn.example.test/') and u != cdn]
        self.assertEqual(subdomain_probes, [])
        origin_probes = [u for u in seen if u.startswith(main) and u != main]
        self.assertTrue(origin_probes)   # the wordlist ran on the scanned origin

    def test_external_host_never_contacted(self):
        """A fully external host in a configuration literal is an observation:
        no request is ever sent to it."""
        def reply(p, h):
            if p == '/':
                return html('<script>const config={"FE_CDN_HOST":"analytics.other.test"};'
                            'const base="https://other.test/guess.js";</script>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder, _ = self.scan('--asset', url)
        self.assertEqual([p for p, _ in seen], ['/'])
        refs = self.refs(folder)
        self.assertTrue(any(r['kind'] == 'hostname' and r['decision'] == 'observe-only'
                            and r['hostname'] == 'analytics.other.test' for r in refs))
        self.assertTrue(any(r['url'] == 'https://other.test/guess.js' and r['decision'] == 'outside-origin'
                            for r in refs))

    # ------------------------------------------------- probing exhaustion

    def test_depth_termination_reason_recorded_in_run_json(self):
        """When the requested page depth cannot be reached and navigation plus
        dictionary probing are exhausted, run.json records the termination
        reason with the deepest page depth reached."""
        wordlist = self.root/'words.txt'
        wordlist.write_text('\n'.join(f'dir{i:02d}/' for i in range(20)) + '\n')
        policy = replace(self.policy, path_probe_enabled=True, path_probe_wordlist=str(wordlist),
                         path_probe_per_page=20, max_depth=3)
        def reply(p, h):
            if p == '/': return html('<p>lonely spa shell</p>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder, _ = self.scan('--asset', url, policy=policy)
        run = self.run_json(folder)['assets'][0]
        self.assertTrue(run['pathProbe'].get('probe_stopped_early'))
        reasons = ' '.join(run['reasons'])
        self.assertIn('page depth 3 not reached: navigation and path discovery exhausted', reasons)
        self.assertIn('deepest reached: 0', reasons)
        self.assertEqual(run['status'], 'partial')

    def test_depth_reached_records_no_termination_reason(self):
        """When navigation itself reaches the requested depth, no termination
        reason is recorded and coverage stays within policy."""
        policy = replace(self.policy, max_depth=1)
        def reply(p, h):
            if p == '/': return html('<a href="/next">next</a>')
            if p == '/next': return html('<p>done</p>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder, _ = self.scan('--asset', url, policy=policy)
        run = self.run_json(folder)['assets'][0]
        self.assertFalse(any('not reached' in r for r in run['reasons']))
        self.assertEqual(run['status'], 'completed')


if __name__ == '__main__':
    unittest.main()
