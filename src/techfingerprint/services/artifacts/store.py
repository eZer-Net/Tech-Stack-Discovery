"""One inventory, immutable content-addressed blobs, provenance per observation.

Logging-category owner of the Domain Records: ``inventory.jsonl``,
``references.jsonl`` and ``forms.jsonl`` under the artifact root — the
stored-fact journals whose rows are domain data, not process narration.
Operational Events and Technical Logs are owned elsewhere (see
``infrastructure/events/writer.py``).
"""
from dataclasses import dataclass
from pathlib import Path
from hashlib import sha256
import os
from urllib.parse import urlsplit
from techfingerprint.shared.urls import normalize_url, public_url
from techfingerprint.infrastructure.filesystem.jsonl import append_jsonl
@dataclass(frozen=True)
class Artifact:
    id: str
    endpoint: object
    url: str
    mime: str
    status: int
    path: Path
    depth: int
    headers: dict
    complete: bool
    security: dict
    source: str
    protocol_version: str | None
    role: str = 'primary'
    header_evidence: tuple = ()
    content_digest: str | None = None
    url_digest: str | None = None
    har_cookie_names: tuple[str, ...] = ()

    def text(self):
        return self.path.read_bytes().decode('utf-8', errors='replace')

class ArtifactStore:
    """Content-addressed artifact storage with an injectable security observer.

    ``security_observer`` receives ``({'url', 'status_code', 'header'}, origin)``
    for every primary HTTP/HAR response and returns the securityObservation
    dict recorded in the inventory. The wiring layer injects the analysis
    service's header observer; the store itself never imports analyzers.
    """

    def __init__(self, root, security_observer=None, header_observer=None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.security_observer = security_observer
        self.header_observer = header_observer
        self.items = []
        self.blobs = {}
        self.references = []
        self.forms = []
        for filename in ('inventory.jsonl', 'references.jsonl'):
            (self.root / filename).touch(exist_ok=True)

    @staticmethod
    def kind(url, mime):
        ext = Path(urlsplit(url).path).suffix.lower()
        if mime.startswith('application/vnd.techstack.source+'):
            return ('extracted-sources', '.' + mime.rsplit('+', 1)[-1])
        if mime == 'application/vnd.techstack.tls+json':
            return ('tls', '.json')
        if mime == 'application/vnd.techstack.websocket+json':
            return ('websocket', '.json')
        if mime == 'application/vnd.techstack.websocket-message':
            return ('websocket', '.bin')
        if mime == 'application/vnd.techstack.websocket-text':
            return ('websocket', '.txt')
        if ext == '.map':
            return ('source-maps', '.map')
        if 'html' in mime:
            return ('html', '.html')
        if 'javascript' in mime or 'ecmascript' in mime or ext in ('.js', '.mjs', '.cjs'):
            return ('javascript', ext if ext in ('.js', '.mjs', '.cjs') else '.js')
        if 'css' in mime:
            return ('css', '.css')
        if 'manifest' in mime or ext == '.webmanifest':
            return ('manifests', '.webmanifest')
        if 'json' in mime:
            return ('json', '.json')
        if 'xml' in mime:
            return ('xml', '.xml')
        if mime == 'application/wasm':
            return ('other', '.wasm')
        return ('other', '.txt' if mime.startswith('text/') else '.bin')

    def save(self, endpoint, url, status, headers, mime, body, depth, parent=None, complete=True,
             source='http', original_name=None, protocol_version=None, role='primary', *, har_cookie_names=()):
        digest = sha256(body).hexdigest()
        kind, ext = self.kind(url, mime)
        key = (digest, kind, ext, role)
        if key not in self.blobs:
            path = (self.root / 'dependencies' if role == 'dependency' else self.root) / kind / (digest + ext)
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 384), 'wb') as f:
                    f.write(body)
            self.blobs[key] = path
        path = self.blobs[key]
        ident = f'artifact-{len(self.items) + 1:06d}'
        allowed = {'server', 'x-powered-by', 'content-type', 'content-encoding', 'content-length', 'etag', 'last-modified', 'cache-control', 'vary', 'strict-transport-security', 'sec-websocket-protocol', 'sec-websocket-extensions'}
        safe = {k.lower(): v for k, v in headers.items() if k.lower() in allowed}
        observer = self.security_observer
        security = observer({'url': url, 'status_code': status, 'header': headers}, endpoint.url) if observer and role == 'primary' and source in ('http', 'har') and urlsplit(url).scheme in ('http', 'https') else {'assessment': 'not-assessed'}
        # Отпечатки вычисляются на входе. Значения новых заголовков не сохраняются.
        header_evidence = ()
        if self.header_observer and role == 'primary' and source in ('http', 'har'):
            header_evidence = self.header_observer(headers)
        analysis_headers = safe
        if status == 101 and source in ('har', 'websocket-handshake'):
            upgrades = [v.strip().lower() for key, values in headers.items() if key.lower() == 'upgrade'
                        for v in values]
            if upgrades:
                selected = 'websocket' if upgrades == ['websocket'] else 'other'
                analysis_headers = {**safe, 'upgrade': [selected]}
        # Анализу нужна точная привязка ссылки к варианту ответа без сохранения query.
        url_digest = sha256(normalize_url(url).encode()).hexdigest() if 'json' in mime or kind == 'source-maps' else None
        item = Artifact(ident, endpoint, public_url(url), mime, status, path, depth, analysis_headers, complete, security, source, protocol_version, role,
                        header_evidence, digest, url_digest, har_cookie_names)
        self.items.append(item)
        append_jsonl(self.root / 'inventory.jsonl', {'id': ident, 'assetId': endpoint.asset.id, 'serviceId': endpoint.key, 'port': endpoint.port, 'url': item.url, 'statusCode': status, 'contentType': mime, 'type': kind, 'size': len(body), 'sha256': digest, 'localPath': str(path.relative_to(self.root)), 'discoveredFrom': parent, 'depth': depth, 'complete': complete, 'source': source, 'role': role, 'headers': safe, 'securityObservation': security, 'originalName': original_name, 'httpVersion': protocol_version})
        return item

    def reference(self, artifact, target, kind, decision, depth):
        row = {'sourceArtifact': artifact.id, 'assetId': artifact.endpoint.asset.id, 'serviceId': artifact.endpoint.key, 'url': None if kind == 'hostname' else public_url(target), 'urlSha256': sha256(target.encode()).hexdigest(), 'kind': kind, 'decision': decision, 'depth': depth}
        row['scheme'] = None if kind == 'hostname' else urlsplit(target).scheme
        if kind == 'hostname':
            row['hostname'] = target
        self.references.append(row)
        append_jsonl(self.root / 'references.jsonl', row)

    def form(self, endpoint, artifact_id, url, method, fields, csrf_used):
        """Record a declared form and, when submitted, the submission metadata.
        Field values (including CSRF secrets) are never recorded."""
        row = {'assetId': endpoint.asset.id, 'assetType': endpoint.asset.type, 'assetValue': endpoint.asset.value,
               'port': endpoint.port, 'protocol': endpoint.protocol, 'serviceId': endpoint.key,
               'sourceArtifact': artifact_id, 'url': public_url(url), 'method': method,
               'fieldNames': [f['name'] for f in fields], 'fieldTypes': [f.get('type') for f in fields],
               'csrfField': csrf_used, 'submitted': bool(method)}
        self.forms.append(row)
        append_jsonl(self.root / 'forms.jsonl', row)
        return row
