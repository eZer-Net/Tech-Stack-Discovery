"""Passive subprotocol observations from recorded WebSocket handshakes.

Sources for the original mapping of protocol identifiers:

- RFC 6455 §4.2.2 and the IANA WebSocket Subprotocol Name Registry:
  https://www.rfc-editor.org/rfc/rfc6455#section-4.2.2
  https://www.iana.org/assignments/websocket/#subprotocol-name
- GraphQL: Apollo's legacy transport and the graphql-ws protocol (MIT):
  https://www.apollographql.com/docs/react/data/subscriptions
  https://github.com/enisdenjo/graphql-ws/blob/master/PROTOCOL.md
- MQTT §6 and AMQP WebSocket Binding §2.1 (OASIS publication terms):
  https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html
  https://docs.oasis-open.org/amqp-bindmap/amqp-wsb/v1.0/amqp-wsb-v1.0.html
- WAMP's registered identifier (IETF Trust terms for the draft):
  https://wamp-proto.org/wamp_latest_ietf.html
- STOMP registrations identify the specific protocol versions:
  https://stomp.github.io/stomp-specification-1.2.html (CC BY 3.0)

Only public identifiers are used. No specification text or third-party
code is included. A selected token identifies the stated wire protocol;
servers or public HAR files can misrepresent a selection. This cannot
identify a product, or versions absent from the token itself.
"""
import json

from techfingerprint.services.analysis.analyzers.base import BaseAnalyzer

_SUBPROTOCOLS = {
    'graphql-ws': ('GraphQL over WebSocket', None),
    'graphql-transport-ws': ('GraphQL over WebSocket', None),
    'mqtt': ('MQTT', None),
    'v10.stomp': ('STOMP', '1.0'),
    'v11.stomp': ('STOMP', '1.1'),
    'v12.stomp': ('STOMP', '1.2'),
    'wamp': ('WAMP', None),
    'amqp': ('AMQP', None),
}


class WebSocketProtocolAnalyzer(BaseAnalyzer):
    def supports(self, artifact):
        if artifact.role != 'primary' or artifact.status != 101:
            return False
        if artifact.source == 'har':
            return True
        return (artifact.source == 'websocket-handshake' and artifact.complete
                and artifact.mime == 'application/vnd.techstack.websocket+json')

    def analyze(self, artifact, emit):
        values = artifact.headers.get('sec-websocket-protocol', [])
        if len(values) != 1:
            return
        token = values[0].strip(' \t')
        observation = _SUBPROTOCOLS.get(token)
        if observation is None:
            return
        upgrades = artifact.headers.get('upgrade')
        if upgrades is not None and [value.strip(' \t').lower() for value in upgrades] != ['websocket']:
            return
        if artifact.source == 'websocket-handshake':
            try:
                handshake = json.loads(artifact.text())
            except ValueError:
                return
            if not isinstance(handshake, dict) or handshake.get('subprotocol') != token:
                return
        name, version = observation
        confidence = 'likely' if artifact.source == 'har' else 'certain'
        emit(name, version, confidence, f'Negotiated WebSocket subprotocol: {token}', 'protocol')
