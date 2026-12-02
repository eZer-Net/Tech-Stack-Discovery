import tempfile
import unittest
from pathlib import Path

from techfingerprint.services.analysis.evidence import Evidence, EvidenceStore
from techfingerprint.services.analysis.inference import IMPLIED_SOURCE, emit_implied


class InferenceEvidenceTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.evidence = EvidenceStore(Path(directory.name) / 'evidence.jsonl')

    def add(self, name, *, asset_id=1, service_id='https', source='Local content signature',
            artifact='page', version=None):
        row = Evidence(asset_id, 'domain', f'asset-{asset_id}.test', None, 'tcp', name,
                       version, 'likely', 'framework', source, artifact, service_id)
        self.evidence.add(row)
        return row

    def implied(self):
        emit_implied(self.evidence)
        return [row for row in self.evidence.items if row.source == IMPLIED_SOURCE]

    def test_same_framework_implies_runtime_independently_per_asset_and_service(self):
        self.add('Django', service_id='https', artifact='page-https')
        self.add('Django', service_id='http', artifact='page-http')
        self.add('Django', asset_id=2, service_id='https', artifact='page-other-asset')

        self.assertCountEqual(
            [(row.asset_id, row.service_id, row.artifact_id, row.name) for row in self.implied()],
            [(1, 'https', 'page-https', 'Python'), (1, 'http', 'page-http', 'Python'),
             (2, 'https', 'page-other-asset', 'Python')],
        )

    def test_direct_detection_only_suppresses_duplicate_in_same_scope(self):
        self.add('Django', service_id='https')
        direct = self.add('Python', service_id='https', source='HTTP x-powered-by', version='3.12')
        self.add('Django', service_id='http')
        self.add('Django', service_id='http', source='Cookie name Set-Cookie: csrftoken')

        self.assertEqual([(row.service_id, row.name) for row in self.implied()], [('http', 'Python')])
        self.assertEqual([(row.service_id, row.name) for row in self.implied()], [('http', 'Python')])
        self.assertIn(direct, self.evidence.items)

    def test_wagtail_transitive_inference_keeps_original_artifact(self):
        self.add('Wagtail', source='HTML generator metadata', artifact='generator')
        self.add('Wagtail', source='Characteristic CMS reference in content', artifact='content')
        self.add('Django', source='Declared package dependency (not runtime proof)', artifact='package')

        self.assertEqual(
            [(row.name, row.confidence, row.artifact_id, row.version) for row in self.implied()],
            [('Python', 'unsure', 'generator', None)],
        )

    def test_client_markers_only_imply_client_dependencies(self):
        self.add('Next.js', artifact='local-client')
        self.add('Nuxt', source='Linked dependency: Local content signature', artifact='linked-client')

        self.assertCountEqual(
            [(row.name, row.artifact_id) for row in self.implied()],
            [('React', 'local-client'), ('Vue.js', 'linked-client')],
        )

    def test_nextjs_server_header_remains_eligible_to_imply_runtime(self):
        self.add('Next.js', artifact='client', version='14.1.2')
        self.add('Next.js', source='HTTP x-powered-by', artifact='server')

        self.assertEqual(
            [row.artifact_id for row in self.implied() if row.name == 'Node.js'],
            ['server'],
        )

    def test_package_and_linked_observations_do_not_imply_backend_runtime(self):
        self.add('Django', source='Declared package dependency (not runtime proof)')
        self.add('Ruby on Rails', source='Package lockfile: rails.gemfile')
        self.add('Laravel', source='Syft local package inventory')
        self.add('Express', source='Linked dependency: Local content signature')
        self.add('Spring', source='Retire.js local library identification')

        self.assertEqual(self.implied(), [])
