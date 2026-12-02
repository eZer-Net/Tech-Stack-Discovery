import json
import tempfile
import unittest

from techfingerprint.services.analysis.analyzers.protocols import WebSocketProtocolAnalyzer
from techfingerprint.services.artifacts.store import ArtifactStore
from techfingerprint.shared.models import AssetRecord, ServiceEndpoint


class ProtocolFingerprintTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = ArtifactStore(directory.name)
        self.analyzer = WebSocketProtocolAnalyzer()

    def artifact(self, reply, *, source='websocket-handshake', status=101,
                 saved='not set', mime='application/vnd.techstack.websocket+json',
                 complete=True, role='primary', upgrade=None):
        url = 'https://example.test/socket' if source == 'har' else 'wss://example.test/socket'
        endpoint = ServiceEndpoint(AssetRecord(1, url, 'url'), url)
        body = json.dumps({'subprotocol': reply[0] if saved == 'not set' and reply else saved}).encode()
        headers = {'Sec-WebSocket-Protocol': reply} if reply is not None else {}
        if upgrade is not None:
            headers['Upgrade'] = upgrade
        return self.store.save(endpoint, url, status, headers, mime, body, 0,
                               source=source, complete=complete, role=role)

    def detect(self, artifact):
        rows = []
        if self.analyzer.supports(artifact):
            self.analyzer.analyze(artifact, lambda *values: rows.append(values))
        return rows

    def test_exact_response_token_identifies_only_the_documented_protocol(self):
        for token, name, version in (
            ('graphql-ws', 'GraphQL over WebSocket', None),
            ('graphql-transport-ws', 'GraphQL over WebSocket', None),
            ('mqtt', 'MQTT', None),
            ('v10.stomp', 'STOMP', '1.0'),
            ('v11.stomp', 'STOMP', '1.1'),
            ('v12.stomp', 'STOMP', '1.2'),
            ('wamp', 'WAMP', None),
            ('amqp', 'AMQP', None),
        ):
            with self.subTest(token=token):
                self.assertEqual(self.detect(self.artifact([token])), [
                    (name, version, 'certain', f'Negotiated WebSocket subprotocol: {token}', 'protocol'),
                ])
                almost = token + '.invalid'
                self.assertEqual(self.detect(self.artifact([almost])), [])

    def test_ambiguous_or_unconfirmed_handshake_is_ignored(self):
        for reply, saved in (
            (None, 'mqtt'), (['mqtt'], None), (['mqtt'], 'amqp'),
            (['mqtt', 'mqtt'], 'mqtt'), (['mqtt, amqp'], 'mqtt'), (['MQTT'], 'MQTT'),
        ):
            with self.subTest(reply=reply, saved=saved):
                self.assertEqual(self.detect(self.artifact(reply, saved=saved)), [])

    def test_selected_har_response_can_use_header_without_a_captured_body(self):
        artifact = self.artifact([' \tmqtt\t '], source='har', mime='application/octet-stream', complete=False)
        expected = [('MQTT', None, 'likely', 'Negotiated WebSocket subprotocol: mqtt', 'protocol')]
        self.assertEqual(self.detect(artifact), expected)
        for upgrade, rows in ((['WebSocket'], expected), (['h2c'], []), (['websocket', 'h2c'], [])):
            with self.subTest(upgrade=upgrade):
                captured = self.artifact(['mqtt'], source='har', complete=False, upgrade=upgrade)
                self.assertEqual(self.detect(captured), rows)

    def test_only_primary_response_upgrades_are_eligible(self):
        for fields in (
            {'source': 'websocket-message'}, {'source': 'http'}, {'source': 'har', 'status': 200},
            {'status': 400}, {'mime': 'application/json'}, {'role': 'dependency'}, {'complete': False},
        ):
            with self.subTest(fields=fields):
                self.assertEqual(self.detect(self.artifact(['mqtt'], **fields)), [])
