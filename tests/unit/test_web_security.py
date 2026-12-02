import json
import tempfile
import unittest
from pathlib import Path

from techfingerprint.services.analysis.web_security import observe, summarize, REPORT_NAME
from techfingerprint.services.analysis.classifier import classify_technology
from techfingerprint.services.reporting.final_report import validate_technology_report


def record(headers, **kwargs):
    return {"status_code": 200, "url": "https://example.test/", "header": headers, **kwargs}


class WebSecurityTests(unittest.TestCase):
    def test_multi_cookie_mixed_flags_and_expires(self):
        item = observe(record({"Set_Cookie": ["sid=SECRET; HttpOnly; Secure; SameSite=Lax; Expires=Wed, 21 Oct 2030 07:28:00 GMT", "prefs=PRIVATE; SameSite=None"], "Content-Security-Policy": "default-src 'self'", "strict_transport_security": "max-age=3600"}), "example.test")
        self.assertEqual(item['cookies']['parsed'], 2)
        self.assertEqual(item['cookies']['attributes'], {"HttpOnly": 1, "Secure": 1, "SameSite": 2})
        self.assertEqual(item['cookies']['sameSiteModes'], {'strict': 0, 'lax': 1, 'none': 1})
        self.assertTrue(item['headers']['CSP'])
        self.assertTrue(item['headers']['HSTS'])
        self.assertFalse(item['headers']['X-Frame-Options'])
        summary = summarize([item])
        self.assertIn('HttpOnly: 1/2 parsed cookies', summary)
        self.assertNotIn('SECRET', json.dumps(item) + summary)
        self.assertNotIn('PRIVATE', json.dumps(item) + summary)
        self.assertNotIn('default-src', json.dumps(item) + summary)

    def test_folded_cookie_is_not_guessed(self):
        item = observe(record({'set_cookie': 'a=secret; Secure, b=secret; HttpOnly'}), 'example.test')
        self.assertTrue(item['cookies']['setCookieObserved'])
        self.assertEqual(item['cookies']['parsed'], 0)
        self.assertEqual(item['cookies']['unparsed'], 1)
        self.assertIn('Secure: not assessed', summarize([item]))

    def test_no_cookie_is_not_missing_cookie_flag(self):
        item = observe(record({'server': 'nginx'}), 'example.test')
        self.assertIn('Cookies (Set-Cookie): 0/1 responses', summarize([item]))
        self.assertIn('HttpOnly: not assessed', summarize([item]))

    def test_restricted_missing_headers_and_cross_host_are_not_assessed(self):
        for r in [record({'server': 'nginx'}, status_code=429), record({}), record({'server':'nginx'}, final_url='https://other.test/'), record({'server':'nginx'}, failed=True)]:
            with self.subTest(record=r):
                item = observe(r, 'example.test')
                self.assertEqual(item['assessment'], 'not-assessed')
                self.assertIsNone(summarize([item]))

    def test_hsts_not_assessed_over_http(self):
        item = observe(record({'strict_transport_security': 'max-age=3600'}, url='http://example.test/'), 'example.test')
        self.assertIsNone(item['headers']['HSTS'])
        self.assertIn('HSTS: not assessed', summarize([item]))

    def test_combined_summary_does_not_hide_unassessed_response(self):
        item = observe(record({'server':'nginx'}), 'example.test')
        blocked = observe(record({'server':'nginx'}, status_code=429), 'example.test')
        self.assertIn('Observed 1/2 HTTP responses', summarize([item, blocked]))

    def test_ipv6_and_explicit_port(self):
        r = record({'server':'nginx'}, url='https://[2001:db8::1]/')
        self.assertEqual(observe(r, '2001:db8::1')['assessment'], 'observed')
        r = record({'server':'nginx'}, url='https://example.test:8443/')
        self.assertEqual(observe(r, 'https://example.test:8443/')['assessment'], 'observed')
        self.assertEqual(observe(r, 'https://example.test:443/')['assessment'], 'not-assessed')
        self.assertEqual(observe(record({'server':'nginx'}), 'https://example.test:443/')['assessment'], 'observed')
