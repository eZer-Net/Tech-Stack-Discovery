"""Browser-fingerprint regressions: complete Chrome-ordered header sets with
matching client hints, honest Accept-Encoding, no library markers on the wire,
meta-refresh navigation (no-JS challenge fallback), and soft-404 probing."""
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import asdict, replace
from io import StringIO
from pathlib import Path

from techfingerprint.cli import main
from techfingerprint.infrastructure.configuration.settings import CollectionPolicy
from techfingerprint.services.collection.transport.http import request_headers, _ACCEPT_ENCODING
from tests.regression.test_navigation_regression import html
from tests.integration.test_unified import local_http

CHROME_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36'
FIREFOX_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0'


class RequestHeaderShapeTests(unittest.TestCase):

    def test_navigation_headers_match_chrome_order_and_hints(self):
        h = request_headers('https://host/next', navigation=True, dependency=False,
                            referer='https://host/', user_agent=CHROME_UA)
        keys = list(h)
        self.assertIn('sec-ch-ua', h)
        self.assertIn('"Google Chrome";v="142"', h['sec-ch-ua'])
        self.assertEqual(h['sec-ch-ua-mobile'], '?0')
        self.assertEqual(h['sec-ch-ua-platform'], '"macOS"')
        self.assertEqual(h['sec-fetch-site'], 'same-origin')
        self.assertEqual(h['sec-fetch-dest'], 'document')
        self.assertEqual(h['upgrade-insecure-requests'], '1')
        # Chrome wire order: hints, upgrade-insecure-requests, UA, accept,
        # sec-fetch-*, accept-encoding, accept-language, referer last.
        self.assertLess(keys.index('upgrade-insecure-requests'), keys.index('user-agent'))
        self.assertLess(keys.index('user-agent'), keys.index('accept'))
        self.assertLess(keys.index('accept'), keys.index('sec-fetch-site'))
        self.assertLess(keys.index('accept-encoding'), keys.index('accept-language'))
        self.assertEqual(keys[-1], 'referer')
        self.assertEqual(h['accept-language'], 'en-US,en;q=0.9')
        self.assertIn('gzip', h['accept-encoding'])

    def test_direct_navigation_sends_site_none_and_resource_fetch_matches(self):
        nav = request_headers('https://host/', navigation=True, dependency=False,
                              referer=None, user_agent=CHROME_UA)
        self.assertEqual(nav['sec-fetch-site'], 'none')
        self.assertNotIn('referer', nav)
        res = request_headers('https://host/assets/app.js', navigation=False, dependency=False,
                              referer='https://host/', user_agent=CHROME_UA)
        self.assertEqual(res['sec-fetch-dest'], 'script')
        self.assertEqual(res['sec-fetch-mode'], 'no-cors')
        self.assertEqual(res['accept'], '*/*')
        self.assertEqual(res['sec-fetch-site'], 'same-origin')
        self.assertTrue(_ACCEPT_ENCODING.startswith('gzip, deflate'))

    def test_non_chrome_user_agent_sends_no_client_hints(self):
        h = request_headers('https://host/', navigation=True, dependency=False,
                            referer=None, user_agent=FIREFOX_UA)
        self.assertNotIn('sec-ch-ua', h)
        self.assertNotIn('sec-ch-ua-mobile', h)
        self.assertNotIn('sec-ch-ua-platform', h)
        self.assertIn('user-agent', h)


class BrowserWireTests(unittest.TestCase):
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

    def test_wire_headers_carry_no_library_markers(self):
        captured = {}
        def reply(p, h):
            captured.setdefault('ua', h.get('User-Agent'))
            captured.setdefault('hints', h.get('sec-ch-ua'))
            captured.setdefault('enc', h.get('Accept-Encoding'))
            captured.setdefault('lang', h.get('Accept-Language'))
            if p == '/': return html('<p>home</p>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url)
        self.assertIn('Chrome/', captured['ua'])
        self.assertNotIn('python-httpx', captured['ua'])
        self.assertIn('Chromium', captured['hints'] or '')
        self.assertIn('gzip', (captured['enc'] or ''))
        self.assertEqual(captured['lang'], 'en-US,en;q=0.9')

    def test_meta_refresh_navigation_is_followed(self):
        """A meta-refresh (the no-JS fallback of WAF challenge pages) is an
        ordinary browser navigation the engine follows."""
        def reply(p, h):
            if p == '/': return html('<noscript><meta http-equiv="refresh" content="0; url=/exhkqyad"></noscript><p>challenge shell</p>')
            if p == '/exhkqyad': return html('<p>next hop</p>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url)
        self.assertIn('/exhkqyad', [p for p, _ in seen])
        refs = rows_from(folder)
        self.assertTrue(any(r['kind'] == 'navigation' and r['decision'] == 'queued' for r in refs))

    def test_probe_soft404_identical_bodies_count_as_misses(self):
        """An origin answering every probe with the seed's exact body (SPA
        catch-all, WAF challenge) produces soft-404s: not hits, not printed."""
        wordlist = self.root/'words.txt'
        wordlist.write_text('alpha/\nbeta/\ngamma/\n')
        policy = replace(self.policy, path_probe_enabled=True, path_probe_wordlist=str(wordlist), path_probe_per_page=3, max_depth=3)
        def reply(p, h):
            if p == '/robots.txt': return 404, [], b''
            return html('<p>identical app shell</p>')
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url, policy=policy)
        run = json.loads((folder/'logs/run.json').read_text())
        pp = run['assets'][0]['pathProbe']
        self.assertEqual(pp.get('probe_hits', 0), 0)
        self.assertEqual(pp.get('probe_soft404s'), 3)
        self.assertEqual(pp.get('probe_misses'), 3)
        self.assertFalse(pp.get('probe_stopped_early'))
        self.assertNotIn('/alpha/', {p for p, _ in seen} - {'/', '/robots.txt', '/alpha/', '/beta/', '/gamma/'})


    def test_probe_soft404_with_per_request_tokens(self):
        """A WAF-style challenge answers every path with the same skeleton plus
        fresh tokens (nonce, timestamp, loader name, page path): normalized
        fingerprints match, so probes are soft-404s, not hits."""
        import random
        wordlist = self.root/'words.txt'
        wordlist.write_text('alpha/\nbeta/\n')
        policy = replace(self.policy, path_probe_enabled=True, path_probe_wordlist=str(wordlist), path_probe_per_page=2, max_depth=3)
        def reply(p, h):
            if p == '/robots.txt': return 404, [], b''
            nonce = ''.join(random.choice('0123456789abcdef') for _ in range(32))
            stamp = str(1795847443389 + len(p))
            loader = ''.join(random.choice('ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789') for _ in range(10))
            body = (f'<html><body>challenge url=http://{h["Host"]}{p} spsn={stamp}_ '
                    f'JSON.parse(\'{{"t":"{stamp}_{nonce}","x":"{nonce}"}}\') '
                    f'<script src="https://cdn.test/static/checkjs/16dbc9/{loader}.js"></script></body></html>').encode()
            return 200, [('Content-Type', 'text/html')], body
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url, policy=policy)
        run = json.loads((folder/'logs/run.json').read_text())
        pp = run['assets'][0]['pathProbe']
        self.assertEqual(pp.get('probe_hits', 0), 0)
        self.assertEqual(pp.get('probe_soft404s'), 2)
        self.assertEqual(pp.get('probe_misses'), 2)


    def test_console_shows_only_navigation_pages_and_depth(self):
        """Media and script fetches are silent in the console; only page
        navigation prints, with its depth and the URLs found in it."""
        def reply(p, h):
            if p == '/':
                return html('<a href="/shop/">shop</a><img src="/logo.png"><img src="/missing.svg"><script src="/app.js"></script>')
            if p == '/logo.png':
                return 200, [('Content-Type', 'image/png')], b'\x89PNG\r\n\x1a\nfake'
            if p == '/missing.svg':
                # A missing image served with an html-bodied 404 (nginx-style)
                # is not a navigation event: silent in the console.
                return 404, [('Content-Type', 'text/html')], b'<html><body>404 not found</body></html>'
            if p == '/app.js':
                return 200, [('Content-Type', 'application/javascript')], b'console.log("bundle")'
            if p == '/shop/':
                return html('<a href="/catalog/">catalog</a>')
            if p == '/catalog/':
                return html('<a href="/shop/">back</a>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            cfg = self.root/'settings.json'; cfg.write_text(json.dumps(asdict(self.policy)))
            out = self.root/'results'
            output = StringIO()
            with redirect_stdout(output):
                code = main(['--asset', url, '--config', str(cfg), '--results-dir', str(out), '--skip-tool-check', '--non-interactive'])
            self.assertEqual(code, 0)
        paths = [p for p, _ in seen]
        # The media and script artifacts were still collected...
        self.assertIn('/logo.png', paths)
        self.assertIn('/app.js', paths)
        self.assertIn('/shop/', paths)
        text = output.getvalue()
        base = url if url.endswith('/') else url + '/'
        # ...but the console shows only the page navigation structure.
        self.assertIn('Depth : 0 /', text)
        self.assertIn('Depth : 1 /', text)
        # Media/script URLs appear only as queued dependencies inside pages.
        self.assertIn('+ Image : logo.png', text)
        self.assertIn('+ JavaScript : app.js', text)
        # No per-asset blocks for them: the block title is never a media URL.
        self.assertNotIn(f'┌─[ {base}logo.png ]', text)
        self.assertNotIn(f'┌─[ {base}app.js ]', text)
        self.assertNotIn(f'┌─[ {base}missing.svg ]', text)
        self.assertNotIn('- tls:', text)
        self.assertNotIn('No references found', text)


def rows_from(folder):
    from techfingerprint.infrastructure.filesystem.jsonl import append_jsonl  # noqa: F401 (parity with other suites)
    lines = (folder/'logs/artifacts/references.jsonl').read_text().splitlines()
    return [json.loads(line) for line in lines if line.strip()]


if __name__ == '__main__':
    unittest.main()
