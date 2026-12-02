import json
import tempfile
import unittest
from unittest.mock import patch

from tools.fingerprint_benchmark import DEFAULT_FIXTURE, replay


class FingerprintBenchmarkTests(unittest.TestCase):
    def test_offline_har_matrix(self):
        samples = json.loads(DEFAULT_FIXTURE.read_text(encoding='utf-8'))['rows']
        with patch('httpx.Client', side_effect=AssertionError('unexpected HTTP request')):
            for sample in samples:
                with self.subTest(sample=sample['label']), tempfile.TemporaryDirectory() as directory:
                    found, evidence = replay(sample, directory)
                    self.assertLessEqual(set(sample['expected']), found.keys())
                    self.assertFalse(found.keys() & set(sample['excluded']))
                    for name in sample['expected']:
                        source = found[name]['source'].splitlines()
                        self.assertEqual(len(source), 3)
                        self.assertTrue(source[0].startswith('Where detected: '))
                        self.assertTrue(source[1].startswith('Detected by: '))
                        self.assertTrue(source[2].startswith('Detection method: '))
                        self.assertNotIn('Unmapped detector', source[1])
                    if sample['label'] == 'collaboration-firebase-module':
                        self.assertEqual(found['Firebase']['version'], '11.8.0')
                        self.assertEqual(next(e for e in evidence if e['name'] == 'Firebase')['category'],
                                         'cloud_platform')
                    if sample['label'] == 'retail-intercom-cloudfront-https-upgrade':
                        self.assertEqual(found['HTTP/3 (advertised)']['confidence'], 'unsure')
                        self.assertIn('advertises h3', found['HTTP/3 (advertised)']['source'])

    def test_package_bytes_are_verified_and_provenance_is_preserved_end_to_end(self):
        import hashlib

        from techfingerprint.services.analysis.analyzers.catalog import FingerprintCatalog

        body = '/*! jQuery v3.7.1 */\n' + ('const example = true;\n' * 100)
        digest = hashlib.sha256(body.encode()).hexdigest()
        package = dict(name='jquery', version='3.7.1', license='MIT', origin='npm',
                       source='https://www.npmjs.com/package/jquery/v/3.7.1',
                       files=[['dist/jquery.js', digest]])
        catalog = FingerprintCatalog([], [package])
        sample = dict(path='/bundle.js?token=redacted', body=body, headers={},
                      mime='application/javascript')
        with patch('techfingerprint.services.analysis.analyzers.catalog.default_catalog', return_value=catalog):
            with tempfile.TemporaryDirectory() as directory:
                found, evidence = replay(sample, directory)
                result = found['jQuery']
                self.assertEqual((result['version'], result['confidence']), ('3.7.1', 'certain'))
                self.assertEqual(result['source'].splitlines()[0], 'Where detected: https://example.test/bundle.js')
                self.assertIn('SHA-256 of a known npm release file', result['source'])
                proofs = [row for row in evidence if row['name'] == 'jQuery']
                self.assertTrue(any(row['source'].startswith('Package artifact digest: ') for row in proofs))
                self.assertTrue(any(not row['source'].startswith('Package artifact digest: ') for row in proofs))
                self.assertEqual({row['category'] for row in proofs}, {'library'})
            with tempfile.TemporaryDirectory() as directory:
                sample['body'] += ' '
                _, evidence = replay(sample, directory)
                self.assertFalse(any(row['source'].startswith('Package artifact digest: ') for row in evidence))
