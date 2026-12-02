from types import SimpleNamespace
import unittest

from techfingerprint.services.analysis.analyzers.signatures import CookieSignatureAnalyzer


class DocumentedCookieFingerprints(unittest.TestCase):
    cases = (
        ('AWS Application Load Balancer', 'load_balancer', ['AWSALB', 'AWSALBCORS'],
         ['AWSALB', 'AWSALBCORS_backup']),
        ('WordPress', 'cms', ['wordpress_logged_in_' + 'a' * 32],
         ['wordpress_logged_in_temporary']),
        ('Matomo', 'analytics', ['matomo_sessid'], ['matomo_sessid_copy']),
        ('Auth.js', 'identity', ['__Secure-authjs.session-token.0', '__Host-authjs.csrf-token'],
         ['__Secure-authjs.session-token.0', 'csrf-token']),
    )

    @staticmethod
    def scan(names, role='primary'):
        artifact = SimpleNamespace(source='http', role=role, security={'cookies': {'names': names}})
        analyzer = CookieSignatureAnalyzer()
        rows = []
        if analyzer.supports(artifact):
            analyzer.analyze(artifact, lambda *row: rows.append(row))
        return rows

    def test_documented_cookie_rules(self):
        for name, category, positive, negative in self.cases:
            with self.subTest(name=name):
                matches = [row for row in self.scan(positive) if row[0] == name]
                self.assertEqual(len(matches), 1)
                _, version, confidence, source, category_found = matches[0]
                self.assertEqual((version, confidence, category_found), (None, 'likely', category))
                self.assertTrue(source.startswith('Documented cookie-name signature: '))
                self.assertNotIn('a' * 32, source)
                self.assertFalse(any(row[0] == name for row in self.scan(negative)))
                self.assertFalse(self.scan(positive, role='dependency'))
