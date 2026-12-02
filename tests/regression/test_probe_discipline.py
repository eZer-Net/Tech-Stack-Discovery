"""Request-discipline regressions: adaptive path probing, probe sub-budget,
blocked-seed probing skip and redirect-only endpoint skip. Local servers only."""
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path

from techfingerprint.cli import main
from techfingerprint.infrastructure.configuration.settings import CollectionPolicy
from tests.regression.test_navigation_regression import html
from tests.integration.test_unified import local_http, rows


class ProbeDisciplineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root = Path(self.tmp.name)
        self.policy = replace(CollectionPolicy(), pause_seconds=0, read_timeout=2, connect_timeout=2, offline_tools=False, websocket_read_timeout=1)

    def scan(self, *args, policy=None):
        cfg = self.root/'settings.json'; cfg.write_text(json.dumps(asdict(policy or self.policy)))
        out = self.root/'results'
        before = set(out.iterdir()) if out.exists() else set()
        with redirect_stdout(StringIO()): code = main([*args, '--config', str(cfg), '--results-dir', str(out), '--skip-tool-check', '--non-interactive'])
        self.assertEqual(code, 0)
        created = set(out.iterdir())-before
        self.assertEqual(len(created), 1)
        return created.pop()

    @staticmethod
    def probe_paths(seen):
        return [p for p, _ in seen if p not in ('/', '/robots.txt')]

    def test_probe_stops_after_consecutive_misses(self):
        """A uniform miss wall (every candidate 404) ends probing early instead
        of walking the whole wordlist on the shared request budget."""
        wordlist = self.root/'words.txt'
        wordlist.write_text('\n'.join(f'dir{i:02d}/' for i in range(30)) + '\n')
        policy = replace(self.policy, path_probe_enabled=True, path_probe_wordlist=str(wordlist), path_probe_per_page=30)
        def reply(p, h):
            if p == '/': return 200, [('Content-Type', 'text/html')], b'<p>home</p>'
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url, policy=policy)
        self.assertLessEqual(len(self.probe_paths(seen)), 13)
        run = json.loads((folder/'logs/run.json').read_text())
        self.assertTrue(run['assets'][0]['pathProbe'].get('probe_stopped_early'))

    def test_probe_skipped_when_seed_is_restricted(self):
        """An origin that 403s its own seed page answers the wordlist the same
        way; probing is skipped entirely and no probe requests are sent."""
        wordlist = self.root/'words.txt'
        wordlist.write_text('admin/\napi/\nconfig/\nuploads/\nbackup/\n')
        policy = replace(self.policy, path_probe_enabled=True, path_probe_wordlist=str(wordlist), path_probe_per_page=5)
        def reply(p, h):
            return 403, [('Content-Type', 'text/html')], b'<html><body>forbidden</body></html>'
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url, policy=policy)
        self.assertEqual(sorted(self.probe_paths(seen)), [])
        run = json.loads((folder/'logs/run.json').read_text())
        self.assertEqual(run['assets'][0]['pathProbe'].get('probe_skipped_status'), 403)

    def test_probe_budget_caps_requests(self):
        """Path probing never consumes more than a quarter of the asset request
        budget even when every candidate answers with a different miss status."""
        statuses = (404, 410, 403, 500)
        wordlist = self.root/'words.txt'
        wordlist.write_text('\n'.join(f'path{i:02d}/' for i in range(60)) + '\n')
        policy = replace(self.policy, path_probe_enabled=True, path_probe_wordlist=str(wordlist), path_probe_per_page=60, max_requests_per_asset=100)
        def reply(p, h):
            if p == '/': return 200, [('Content-Type', 'text/html')], b'<p>home</p>'
            if p == '/robots.txt': return 404, [], b''
            index = int(p.strip('/').removeprefix('path'))
            return statuses[index % len(statuses)], [], b''
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url, policy=policy)
        self.assertLessEqual(len(self.probe_paths(seen)), 25)
        run = json.loads((folder/'logs/run.json').read_text())
        self.assertLessEqual(run['assets'][0]['pathProbe'].get('probe_requests', 0), 25)

    def test_probe_is_fallback_after_navigation_exhausts(self):
        """Navigation first: with a thin SPA homepage (no links) that cannot
        reach the requested depth, dictionary probing starts only after the
        queue drains, and its hits are collected like pages."""
        wordlist = self.root/'words.txt'
        wordlist.write_text('company/\npress/\nabout/\n')
        policy = replace(self.policy, path_probe_enabled=True, path_probe_wordlist=str(wordlist), path_probe_per_page=3, max_depth=3)
        def reply(p, h):
            if p == '/': return 200, [('Content-Type', 'text/html')], b'<p>spa shell</p>'
            if p == '/company/': return 200, [('Content-Type', 'text/html')], b'<p>company</p>'
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url, policy=policy)
        paths = [p for p, _ in seen]
        self.assertIn('/company/', paths)
        run = json.loads((folder/'logs/run.json').read_text())
        self.assertGreaterEqual(run['assets'][0]['pathProbe'].get('probe_fallback_rounds', 0), 1)
        self.assertEqual(run['assets'][0]['pathProbe'].get('probe_hits'), 1)
        # Probing is a fallback: every probe request follows the navigation part.
        last_navigation = max(i for i, p in enumerate(paths) if p in ('/', '/robots.txt'))
        self.assertTrue(all(p in ('/company/', '/press/', '/about/') for p in paths[last_navigation + 1:]))

    def test_no_probing_when_navigation_covers_the_plan(self):
        """When navigation itself reaches the requested depth through the
        service's own links, dictionary probing never starts."""
        wordlist = self.root/'words.txt'
        wordlist.write_text('admin/\napi/\nconfig/\nuploads/\nbackup/\n')
        policy = replace(self.policy, path_probe_enabled=True, path_probe_wordlist=str(wordlist), path_probe_per_page=5, max_depth=2)
        def reply(p, h):
            if p == '/': return html('<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>')
            if p in ('/a', '/b', '/c'): return html('<p>page</p>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url, policy=policy)
        self.assertEqual({p for p, _ in seen}, {'/', '/robots.txt', '/a', '/b', '/c'})
        run = json.loads((folder/'logs/run.json').read_text())
        self.assertIsNone(run['assets'][0]['pathProbe'].get('probe_fallback_rounds'))

    def test_redirect_only_endpoint_skips_robots_and_probing(self):
        """A second endpoint whose seed only redirects to already collected
        content (manual domain scans see http:80 -> https:443) ends after the
        seed chain: no robots fetch, no probing, no repeated target."""
        from techfingerprint.services.collection.budget import Budget
        from techfingerprint.services.collection.engine import CollectionEngine
        from techfingerprint.services.artifacts.store import ArtifactStore
        from techfingerprint.shared.models import AssetRecord
        from techfingerprint.infrastructure.runtime.runner import CommandRunner
        from techfingerprint.shared.models import ServiceEndpoint
        from techfingerprint.ui.presenter import present_page_processed

        def reply(p, h):
            if p == '/one/': return 200, [('Content-Type', 'text/html')], b'<p>one</p>'
            if p == '/two/': return 301, [('Location', '/one/'), ('Content-Type', 'text/html')], b'<p>moved</p>'
            if p == '/robots.txt': return 200, [('Content-Type', 'text/plain')], b'User-agent: *\n'
            return 404, [], b''
        server = ThreadingHTTPServer(('127.0.0.1', 0), type('H', (BaseHTTPRequestHandler,), {
            'log_message': lambda *a: None,
            'do_GET': lambda s: self._reply_get(s, reply),
        }))
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        self.requests_seen = []
        try:
            base = f'http://127.0.0.1:{server.server_port}'
            asset = AssetRecord(id=1, value='127.0.0.1', type='ip')
            store = ArtifactStore(self.root/'artifacts')
            policy = replace(self.policy, path_probe_enabled=True, path_probe_wordlist='')
            budget = Budget(policy, CommandRunner(self.root/'commands.jsonl', operation_pause=0))
            engine = CollectionEngine(policy, budget, store, self.root, on_page=present_page_processed)
            engine.collect(ServiceEndpoint(asset, base + '/one/', server.server_port, 'http'))
            engine.collect(ServiceEndpoint(asset, base + '/two/', server.server_port, 'http'))
            counts = {}
            for path, _ in self.requests_seen:
                counts[path] = counts.get(path, 0) + 1
        finally:
            server.shutdown(); server.server_close(); thread.join()
        self.assertEqual(counts.get('/one/'), 1)
        self.assertEqual(counts.get('/two/'), 1)
        self.assertEqual(counts.get('/robots.txt'), 1)
        self.assertEqual(engine.stats.get('redirect_only_endpoints'), 1)

    def _reply_get(self, handler, callback):
        path = handler.path
        self.requests_seen.append((path, handler.headers.get('Cookie', '')))
        status, headers, body = callback(path, handler.headers)
        handler.send_response(status)
        for k, v in headers: handler.send_header(k, v)
        handler.send_header('Content-Length', str(len(body))); handler.end_headers()
        try: handler.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError): pass


if __name__ == '__main__':
    unittest.main()
