import unittest

from techfingerprint.services.analysis.adapters import retire, syft


class OfflineEvidenceTests(unittest.TestCase):
    def test_syft_keeps_each_known_location_and_deduplicates_paths(self):
        rows = []
        syft.parse({'artifacts': [{'name': 'Django', 'version': '5.2.1', 'locations': [
            {'path': '/staging/artifact-1/package.json', 'accessPath': '/staging/artifact-1/package.json'},
            {'path': '/staging/artifact-2/package-lock.json'},
            {'path': '/unrelated/package-lock.json'},
        ]}]}, {'artifact-1', 'artifact-2'}, 'endpoint', lambda *row: rows.append(row))
        self.assertEqual([(r[1], r[2], r[5], r[6]) for r in rows],
                         [('Django', '5.2.1', 'framework', 'artifact-1'),
                          ('Django', '5.2.1', 'framework', 'artifact-2')])

    def test_retire_ignores_malformed_entries_and_classifies_known_framework(self):
        rows = []
        retire.parse({'data': [{'file': 'irrelevant.js', 'results': None},
                               {'file': 'captured.js', 'results': [
                                   {'component': 'React', 'version': '19.0.0'},
                                   {'component': 'React', 'version': ['invented']},
                               ]}]}, {'captured.js': 'artifact-1'}, 'endpoint',
                     lambda *row: rows.append(row))
        self.assertEqual([(r[1], r[2], r[5], r[6]) for r in rows],
                         [('React', '19.0.0', 'framework', 'artifact-1')])
