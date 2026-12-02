"""Built-in path discovery regressions: probes, robots/sitemap, forms, CSRF,
cookie-name evidence and unrestricted status codes. Local servers only."""
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from techfingerprint.cli import main
from techfingerprint.infrastructure.configuration.settings import CollectionPolicy
from techfingerprint.services.collection.probe import PathProber
from tests.integration.test_unified import local_http, rows
from tests.regression.test_navigation_regression import html, js


def form_http(callback):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_GET(self):
            seen.append(('GET', self.path, self.headers.get('Cookie', '')))
            status, headers, body = callback(self.path, self.headers, b'')
            self.send_response(status)
            for k, v in headers: self.send_header(k, v)
            self.send_header('Content-Length', str(len(body))); self.end_headers()
            try: self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError): pass
        def do_POST(self):
            length = int(self.headers.get('Content-Length', 0) or 0)
            payload = self.rfile.read(length)
            seen.append(('POST', self.path, payload))
            status, headers, body = callback(self.path, self.headers, payload)
            self.send_response(status)
            for k, v in headers: self.send_header(k, v)
            self.send_header('Content-Length', str(len(body))); self.end_headers()
            try: self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError): pass
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    return server, thread, seen


class PathDiscoveryTests(unittest.TestCase):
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

    def test_probe_hits_are_collected_and_misses_logged(self):
        wordlist = self.root/'words.txt'
        wordlist.write_text('admin/\napi/\nconfig/\nuploads/\nbackup/\n')
        policy = replace(self.policy, path_probe_enabled=True, path_probe_wordlist=str(wordlist), path_probe_per_page=4)
        def reply(p, h):
            if p == '/': return html('<p>home</p>')
            if p == '/admin/': return html('<script src="/admin/app.js"></script>/* React v18.2.0 */')
            if p == '/admin/app.js': return js('/* jQuery v3.7.1 */')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url, policy=policy)
        paths = {p for p, _ in seen}
        self.assertIn('/admin/', paths)
        self.assertIn('/admin/app.js', paths)
        refs = rows(folder/'logs/artifacts/references.jsonl')
        self.assertTrue(any(r['kind'] == 'probe' and r['url'].endswith('/admin/') and r['decision'] == 'queued' for r in refs))
        self.assertTrue(any(r['kind'] == 'probe' and r['decision'] == 'depth-limit' for r in refs) is False)
        tech = json.loads((folder/'technologies.json').read_text())['technologies']
        self.assertIn('React', [t['name'] for t in tech])
        run = json.loads((folder/'logs/run.json').read_text())
        self.assertGreater(run['assets'][0]['pathProbe'].get('probe_candidates', 0), 0)
        self.assertGreater(run['assets'][0]['pathProbe'].get('probe_hits', 0), 0)
        self.assertGreater(run['assets'][0]['pathProbe'].get('probe_misses', 0), 0)

    def test_probe_respects_page_depth(self):
        def reply(p, h):
            if p == '/': return html('<p>home</p>')
            return 404, [], b''
        policy = replace(self.policy, path_probe_enabled=True, path_probe_per_page=5, max_depth=0)
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url, policy=policy)
        # Only the seed page and robots.txt are requested; with depth 0 the
        # navigation-first engine never schedules dictionary candidates.
        self.assertEqual({p for p, _ in seen}, {'/', '/robots.txt'})
        refs = rows(folder/'logs/artifacts/references.jsonl')
        self.assertFalse(any(r['kind'] == 'probe' for r in refs))

    def test_robots_and_sitemap_feed_discovery(self):
        def reply(p, h):
            if p == '/': return html('<p>home</p>')
            if p == '/robots.txt': return 200, [('Content-Type', 'text/plain')], b'User-agent: *\nDisallow: /secret-dir/\nSitemap: /sitemap.xml\n'
            if p == '/sitemap.xml': return 200, [('Content-Type', 'application/xml')], b'<urlset><url><loc>%s/page-a</loc></url><url><loc>%s/page-b</loc></url></urlset>' % (url.encode(), url.encode())
            if p in ('/secret-dir/', '/page-a', '/page-b'): return html('<p>found</p>')
            return 404, [], b''
        policy = replace(self.policy, path_probe_enabled=True, path_probe_per_page=2)
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url, policy=policy)
        paths = {p for p, _ in seen}
        self.assertIn('/robots.txt', paths)
        self.assertIn('/sitemap.xml', paths)
        self.assertIn('/secret-dir/', paths)
        self.assertIn('/page-a', paths)
        self.assertIn('/page-b', paths)
        refs = rows(folder/'logs/artifacts/references.jsonl')
        self.assertTrue(any(r['kind'] == 'robots-path' and r['url'].endswith('/secret-dir/') for r in refs))
        self.assertTrue(any(r['kind'] == 'sitemap-url' and r['url'].endswith('/page-a') for r in refs))

    def test_form_get_submission_uses_resolved_csrf_token(self):
        def reply(p, h, payload):
            if p == '/': return 200, [('Content-Type', 'text/html'), ('Set-Cookie', 'PHPSESSID=PRIVATE; Path=/; HttpOnly')], b'<meta name="csrf-token" content="SECRET123"><form action="/search" method="get"><input type="hidden" name="_token"><input type="text" name="q" value="tech"></form>'
            if p.startswith('/search'): return 200, [('Content-Type', 'text/html')], b'<p>results</p>'
            return 404, [], b''
        policy = replace(self.policy, form_submission='get')
        server, thread, seen = form_http(reply)
        try:
            url = f'http://127.0.0.1:{server.server_port}'
            folder = self.scan('--asset', url, policy=policy)
        finally:
            server.shutdown(); server.server_close(); thread.join()
        searches = [p for m, p, _ in seen if m == 'GET' and p.startswith('/search')]
        self.assertEqual(len(searches), 1)
        query = parse_qs(urlparse(searches[0]).query)
        self.assertEqual(query.get('_token'), ['SECRET123'])
        self.assertEqual(query.get('q'), ['tech'])
        forms = rows(folder/'logs/artifacts/forms.jsonl')
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]['method'], 'get')
        self.assertEqual(forms[0]['csrfField'], '_token')
        self.assertNotIn('SECRET123', (folder/'logs/artifacts/forms.jsonl').read_text())
        tech = json.loads((folder/'technologies.json').read_text())['technologies']
        self.assertIn('Laravel', [t['name'] for t in tech])
        # Cookie-name evidence from the same scan.
        names = [t['name'] for t in tech]
        self.assertIn('PHP', names)

    def test_form_post_submission_when_policy_allows(self):
        def reply(p, h, payload):
            if p == '/': return 200, [('Content-Type', 'text/html')], b'<form action="/login" method="post"><input type="text" name="user" value="scanner"></form>'
            if p == '/login' and h.get('Content-Type') == 'application/x-www-form-urlencoded':
                fields = parse_qs(payload.decode())
                self.assertEqual(fields.get('user'), ['scanner'])
                return 200, [('Content-Type', 'text/html')], b'<p>welcome</p><script src="/panel.js"></script>'
            if p == '/panel.js': return js('/* jQuery v3.7.1 */')
            return 404, [], b''
        policy = replace(self.policy, form_submission='post')
        server, thread, seen = form_http(reply)
        try:
            url = f'http://127.0.0.1:{server.server_port}'
            folder = self.scan('--asset', url, policy=policy)
        finally:
            server.shutdown(); server.server_close(); thread.join()
        posts = [p for m, p, _ in seen if m == 'POST']
        self.assertEqual(posts, ['/login'])
        inv = rows(folder/'logs/artifacts/inventory.jsonl')
        self.assertTrue(any(a['url'].endswith('/login') for a in inv))
        self.assertIn('jQuery', (folder/'technologies.json').read_text())

    def test_forms_respect_depth(self):
        def reply(p, h, payload):
            if p == '/': return 200, [('Content-Type', 'text/html')], b'<form action="/search" method="get"><input name="q"></form>'
            if p.startswith('/search'): return 200, [('Content-Type', 'text/html')], b'<p>results</p>'
            return 404, [], b''
        policy = replace(self.policy, form_submission='get', max_depth=0)
        server, thread, seen = form_http(reply)
        try:
            url = f'http://127.0.0.1:{server.server_port}'
            folder = self.scan('--asset', url, policy=policy)
        finally:
            server.shutdown(); server.server_close(); thread.join()
        self.assertEqual([p for m, p, _ in seen if m == 'GET'], ['/'])
        forms = rows(folder/'logs/artifacts/forms.jsonl')
        self.assertEqual(forms[0]['submitted'], False)

    def test_error_status_bodies_are_analyzed(self):
        def reply(p, h):
            if p == '/': return html('<a href="/gone">gone</a><a href="/broken">broken</a>')
            if p == '/gone': return html('<script src="/app.js"></script>/* React v18.2.0 */', 404)
            if p == '/broken': return 500, [('Content-Type', 'text/html')], b'<meta name="generator" content="WordPress 6.4.3"><p>oops</p>'
            if p == '/app.js': return js('/* jQuery v3.7.1 */')
            return html('fine')
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url)
        paths = {p for p, _ in seen}
        self.assertIn('/app.js', paths)
        tech = json.loads((folder/'technologies.json').read_text())['technologies']
        names = [t['name'] for t in tech]
        self.assertIn('React', names)
        self.assertIn('jQuery', names)
        self.assertIn('WordPress', names)
        inv = rows(folder/'logs/artifacts/inventory.jsonl')
        self.assertTrue(any(a['statusCode'] == 404 and a['complete'] for a in inv))
        self.assertTrue(any(a['statusCode'] == 500 and a['complete'] for a in inv))

    def test_policy_validates_new_fields(self):
        with self.assertRaises(ValueError): replace(self.policy, form_submission='delete')
        with self.assertRaises(ValueError): replace(self.policy, path_probe_per_page=-1)
        with self.assertRaises(ValueError): replace(self.policy, path_probe_wordlist='/nonexistent/wordlist.txt')
        replace(self.policy, form_submission='post', path_probe_enabled=True)  # valid

    def test_prober_wordlist_round_robin(self):
        wordlist = self.root/'words.txt'
        wordlist.write_text('\n'.join(['alpha/', 'beta/', 'gamma/', 'delta/']) + '\n')
        policy = replace(self.policy, path_probe_wordlist=str(wordlist), path_probe_per_page=2)
        prober = PathProber(policy)
        first = prober.candidates('http://example.test/')
        second = prober.candidates('http://example.test/')
        self.assertEqual(len(first), 2)
        self.assertNotEqual(first, second)
        self.assertTrue(all(u.startswith('http://example.test/') for u in first + second))


if __name__ == '__main__':
    unittest.main()
