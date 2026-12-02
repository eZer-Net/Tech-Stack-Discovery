"""Read-only WebSocket capture from explicitly specified endpoints."""
from websockets.sync.client import connect, ClientConnection
from websockets.exceptions import ConnectionClosedOK
from techfingerprint.shared.urls import public_url
from techfingerprint.infrastructure.filesystem.jsonl import append_jsonl
import json
import ssl
from pathlib import Path
from hashlib import sha256

class ObservedConnection(ClientConnection):
    """Capture negotiated TLS metadata before the receive thread starts."""
    def __init__(self, socket, protocol, **kwargs):
        self.tls = None
        if isinstance(socket, ssl.SSLSocket):
            try:
                cert = socket.getpeercert(True)
                self.tls = {'version': socket.version(), 'alpn': socket.selected_alpn_protocol(), 'certificateSha256': sha256(cert).hexdigest() if cert else None}
            except (OSError, ValueError):
                pass
        super().__init__(socket, protocol, **kwargs)


class WebSocketCollector:

    def __init__(self, policy, budget, store, log):
        self.policy = policy
        self.budget = budget
        self.store = store
        self.log = log

    def collect(self, endpoint, depth=0, parent=None):
        self.budget.begin()
        try:
            tls_context = ssl.create_default_context(cafile=str(Path(self.policy.ca_bundle).expanduser())) if self.policy.ca_bundle and endpoint.url.startswith('wss:') else None
            with connect(endpoint.url, ssl=tls_context, proxy=None, create_connection=ObservedConnection, open_timeout=self.policy.connect_timeout, close_timeout=2, max_size=self.policy.max_artifact_bytes, ping_interval=None, user_agent_header=self.policy.user_agent) as ws:
                response = ws.response
                headers = {k.lower(): response.headers.get_all(k) for k in set(response.headers.keys())}
                body = json.dumps({'subprotocol': ws.subprotocol}).encode()
                a = self.store.save(endpoint, endpoint.url, 101, headers, 'application/vnd.techstack.websocket+json', body, depth, parent, source='websocket-handshake')
                if ws.tls:
                    self.store.save(endpoint, endpoint.url, 101, {}, 'application/vnd.techstack.tls+json', json.dumps(ws.tls).encode(), depth, a.id, source='tls')
                append_jsonl(self.log, {'url': public_url(endpoint.url), 'status': 101, 'method': 'websocket handshake'})
                for _ in range(self.policy.websocket_messages):
                    try:
                        message = ws.recv(timeout=self.policy.websocket_read_timeout)
                    except (TimeoutError, ConnectionClosedOK):
                        break
                    data = message.encode() if isinstance(message, str) else message
                    if self.budget.bytes + len(data) > self.policy.max_total_bytes_per_asset:
                        break
                    self.budget.bytes += len(data)
                    self.store.save(endpoint, endpoint.url, 101, {}, 'application/vnd.techstack.websocket-text' if isinstance(message, str) else 'application/vnd.techstack.websocket-message', data, depth, a.id, source='websocket-message')
        finally:
            self.budget.end()
