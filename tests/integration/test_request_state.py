"""Request-state regressions: source-qualified JS literals become navigation,
tracking-only query links are followed, action links stay observations, and a
restricted response that sets cookies is retried in the fresh cookie state."""
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import asdict, replace
from io import StringIO
from pathlib import Path

from techfingerprint.cli import main
from techfingerprint.infrastructure.configuration.settings import CollectionPolicy
from tests.regression.test_navigation_regression import html, js
from tests.integration.test_unified import local_http, rows


class RequestStateTests(unittest.TestCase):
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

    def test_source_qualified_js_literal_becomes_navigation(self):
        """A fully qualified same-origin URL inside a JS bundle is a route a
        browser would open; a relative string stays an observation."""
        def reply(p, h):
            if p == '/': return html('<script src="/app.js"></script>')
            if p == '/app.js': return js(f'const routes={{shop:"http://{h.get("Host", "127.0.0.1")}/shop/mk/main/",legacy:"/old-shop"}};')
            if p == '/shop/mk/main/': return html('<p>shop main</p>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url)
        paths = [p for p, _ in seen]
        self.assertIn('/shop/mk/main/', paths)
        self.assertNotIn('/old-shop', paths)

    def test_tracking_query_link_is_followed_action_query_stays_observation(self):
        def reply(p, h):
            if p == '/': return html('<a href="/promo?utm_source=nav&amp;utm_medium=header">promo</a><a href="/action?change=1">action</a>')
            if p.startswith('/promo'): return html('<p>promo</p>')
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url)
        paths = {p for p, _ in seen}
        self.assertIn('/promo?utm_source=nav&utm_medium=header', paths)
        self.assertNotIn('/action?change=1', paths)
        refs = rows(folder/'logs/artifacts/references.jsonl')
        # Journals redact query strings, so the action link matches by path.
        self.assertTrue(any(r['url'].endswith('/action') and r['decision'] == 'observe-only' for r in refs))

    def test_restricted_response_with_cookies_is_retried_once(self):
        """403 + Set-Cookie is a challenge round-trip: the same URL in the new
        cookie state is re-requested once and can answer 200, like in a browser."""
        calls = []
        def reply(p, h):
            calls.append((p, h.get('Cookie', '')))
            if p == '/':
                if 'waf=OK' not in h.get('Cookie', ''):
                    return 403, [('Content-Type', 'text/html'), ('Set-Cookie', 'waf=OK; Path=/')], b'<html><body>challenge</body></html>'
                return 200, [('Content-Type', 'text/html')], b'<a href="/real">real</a>'
            if p == '/real': return 200, [('Content-Type', 'text/html')], b'<p>real page</p>'
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url)
        home = [(c, ck) for c, ck in calls if c == '/']
        self.assertEqual(len(home), 2)
        self.assertEqual(home[0][1], '')
        self.assertIn('waf=OK', home[1][1])
        self.assertIn('/real', [p for p, _ in seen])
        # Cookie values never reach the journals.
        journal = (folder/'logs/artifacts/http/exchanges.jsonl').read_text()
        self.assertNotIn('waf=OK', journal)
        refs = rows(folder/'logs/artifacts/references.jsonl')
        self.assertTrue(any(r['kind'] == 'cookie-retry' and r['decision'] == 'queued' for r in refs))

    def test_redirect_to_attempted_target_with_new_cookies_is_followed(self):
        """A redirect whose target was attempted before answers the fresh
        outgoing cookie state with a new request instead of stopping."""
        calls = []
        def reply(p, h):
            calls.append((p, h.get('Cookie', '')))
            if p == '/': return html('<a href="/hop">hop</a><a href="/goal">goal</a>')
            if p == '/hop': return 302, [('Location', '/goal')], b''
            if p == '/goal':
                if 'waf=OK' not in h.get('Cookie', ''):
                    return 403, [('Content-Type', 'text/html'), ('Set-Cookie', 'waf=OK; Path=/')], b'<p>challenge</p>'
                return 200, [('Content-Type', 'text/html')], b'<p>welcome</p>'
            return 404, [], b''
        with local_http(reply) as (url, seen):
            folder = self.scan('--asset', url)
        goals = [(ck) for p, ck in calls if p == '/goal']
        self.assertGreaterEqual(len(goals), 2)
        self.assertEqual(goals[0], '')
        self.assertIn('waf=OK', goals[1])
        welcome = [p for p, _ in seen if p == '/goal']
        self.assertIn('/goal', welcome)
        logs = rows(folder/'logs/artifacts/http/exchanges.jsonl')
        self.assertFalse(any(e.get('stopCode') == 'redirect_target_previously_attempted' for e in logs))


if __name__ == '__main__':
    unittest.main()
