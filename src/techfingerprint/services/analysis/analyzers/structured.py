"""Recognize formats in bounded, successful JSON and XML artifacts."""

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from typing import Callable
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree

from techfingerprint.services.analysis.analyzers.base import BaseAnalyzer, SEMVER
from techfingerprint.services.analysis.analyzers.markup import _HTML_BYTE_LIMIT, _HTML_MIME, _MarkupParser, _artifact_kind
from techfingerprint.shared.urls import normalize_url, origin


_MAX_BYTES = 256 * 1024
_SPDX_VERSION = re.compile(r'SPDX-(2\.[0-9]+)')
_OCI_MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
_SAML_METADATA = '{urn:oasis:names:tc:SAML:2.0:metadata}'
_SAML_PROTOCOL = 'urn:oasis:names:tc:SAML:2.0:protocol'
_OPENAPI_VERSION = re.compile(r'3\.[0-9]+\.[0-9]+')
_HTML_SPACE = re.compile(r'[ \t\r\n\f]+')
_DATABASE_RELEASE = re.compile(SEMVER, re.ASCII)
_NEO4J_RELEASE = re.compile(r'[0-9]{1,4}\.[0-9]{1,3}(?:\.[0-9]{1,3})?')
_CLUSTER_UUID = re.compile(r'[A-Za-z0-9_-]{22}')
_ASYNCAPI_VERSION = re.compile(r'[23]\.[0-9]{1,3}\.[0-9]{1,3}')
_OAUTH_METADATA_PATH = '/.well-known/oauth-authorization-server'
_ATOM = '{http://www.w3.org/2005/Atom}'
_JSON_FEED_VERSIONS = {'https://jsonfeed.org/version/1': '1.0',
                       'https://jsonfeed.org/version/1.1': '1.1'}
_MAP_MAPPINGS = re.compile(r'[A-Za-z0-9+/;,]*', re.ASCII)
_MAP_REFERENCES = {'source-map', 'source-map-header'}
_MAP_MEDIA = {'application/json', 'application/octet-stream', 'binary/octet-stream', 'text/plain'}
_MAP_DIRECTIVE = re.compile(
    rb'(?:\A|\n)[ \t]*(?://[#@][ \t]*sourceMappingURL[ \t]*=[ \t]*([^\s]+)'
    rb'|/\*[#@][ \t]*sourceMappingURL[ \t]*=[ \t]*([^\s*]+)[ \t]*\*/)[ \t\r\n]*\Z'
)


def _map_location(artifact):
    mime = artifact.mime.partition(';')[0]
    return (artifact.source in ('http', 'har') and not mime.startswith('application/vnd.techstack.')
            and (mime in _MAP_MEDIA or mime.endswith('+json'))
            and urlsplit(artifact.url).path.lower().endswith('.map'))


def _regular_source_map(doc):
    sources, mappings = doc.get('sources'), doc.get('mappings')
    names = doc.get('names')
    return (doc.get('version') == 3 and type(doc['version']) is int
            and isinstance(sources, list) and all(value is None or isinstance(value, str) for value in sources)
            and isinstance(names, list) and all(isinstance(value, str) for value in names)
            and isinstance(mappings, str) and _MAP_MAPPINGS.fullmatch(mappings))


def _map_directive_digest(artifact):
    with artifact.path.open('rb') as stream:
        offset = max(0, stream.seek(0, 2) - 8192)
        stream.seek(offset)
        tail = stream.read(8192)
    if offset:
        tail = tail.partition(b'\n')[2]
    match = _MAP_DIRECTIVE.search(tail)
    if match is None:
        return None
    try:
        url = normalize_url(urljoin(artifact.url, (match[1] or match[2]).decode('utf-8')))
    except ValueError:
        return None
    return sha256(url.encode()).hexdigest()


@dataclass(frozen=True)
class Signature:
    name: str
    category: str
    method: str
    source_url: str
    match: Callable
    false_positive: str
    related: str
    confidence: str = 'likely'


def _nonempty_str(value):
    return isinstance(value, str) and bool(value.strip())


def _child(doc, key):
    value = doc.get(key)
    return value if isinstance(value, dict) else {}


def _api_info(doc):
    info = _child(doc, 'info')
    return _nonempty_str(info.get('title')) and _nonempty_str(info.get('version'))


def _openapi(doc, _artifact):
    version = doc.get('openapi')
    if (isinstance(version, str) and _OPENAPI_VERSION.fullmatch(version)
            and _api_info(doc)
            and any(isinstance(doc.get(k), dict) for k in ('paths', 'components', 'webhooks'))):
        return version,


def _swagger(doc, _artifact):
    if doc.get('swagger') == '2.0' and _api_info(doc) and isinstance(doc.get('paths'), dict):
        return '2.0',


def _json_api(doc, artifact):
    if (artifact.mime.split(';', 1)[0] == 'application/vnd.api+json'
            and ('data' in doc or isinstance(doc.get('errors'), list))):
        version = _child(doc, 'jsonapi').get('version')
        version = version if version in ('1.0', '1.1') else None
        return version,


def _https_url(value):
    if not _nonempty_str(value) or any(c.isspace() for c in value):
        return False
    try:
        url = urlsplit(value)
        return (url.scheme == 'https' and bool(url.hostname) and url.username is None
                and url.port != 0 and not any(ord(char) < 32 for char in value))
    except ValueError:
        return False


def _openid(doc, _artifact):
    if (all(_https_url(doc.get(key)) for key in ('issuer', 'authorization_endpoint', 'jwks_uri'))
            and isinstance(doc.get('subject_types_supported'), list)
            and any(value in ('public', 'pairwise') for value in doc['subject_types_supported'])
            and isinstance(doc.get('id_token_signing_alg_values_supported'), list)
            and any(_nonempty_str(value) for value in doc['id_token_signing_alg_values_supported'])):
        return None,


def _asyncapi(doc, _artifact):
    version = doc.get('asyncapi')
    if (isinstance(version, str) and _ASYNCAPI_VERSION.fullmatch(version) and _api_info(doc)
            and any(isinstance(doc.get(key), dict) for key in ('channels', 'operations', 'components'))):
        return version,


def _oauth_metadata(doc, artifact):
    if artifact.source not in ('http', 'har'):
        return None
    fields = ('issuer', 'authorization_endpoint', 'token_endpoint')
    if not all(_https_url(doc.get(key)) for key in fields):
        return None
    issuer = urlsplit(doc['issuer'])
    captured = urlsplit(artifact.url)
    if (issuer.query or issuer.fragment or captured.path != _OAUTH_METADATA_PATH + issuer.path.rstrip('/')
            or origin(artifact.url) != origin(doc['issuer'])):
        return None
    response_types = doc.get('response_types_supported')
    if isinstance(response_types, list) and any(_nonempty_str(item) for item in response_types):
        return '2.0',


def _json_feed(doc, _artifact):
    url = doc.get('version')
    if not isinstance(url, str) or url not in _JSON_FEED_VERSIONS or not _nonempty_str(doc.get('title')):
        return None
    items = doc.get('items')
    if isinstance(items, list) and all(
            isinstance(item, dict) and _nonempty_str(item.get('id'))
            and any(isinstance(item.get(key), str) for key in ('content_text', 'content_html'))
            for item in items):
        return _JSON_FEED_VERSIONS[url],


def _web_manifest(doc, artifact):
    if (artifact.mime.split(';', 1)[0] == 'application/manifest+json'
            or urlsplit(artifact.url).path.lower().endswith('.webmanifest')):
        if (_manifest_title(doc)
                and (isinstance(doc.get('icons'), list) or _nonempty_str(doc.get('start_url')))):
            return None,


def _manifest_title(doc):
    return _nonempty_str(doc.get('name')) or _nonempty_str(doc.get('short_name'))


def _linked_manifest_members(doc):
    icons = doc.get('icons')
    return _manifest_title(doc) and (
        _nonempty_str(doc.get('start_url')) or
        (isinstance(icons, list) and any(isinstance(icon, dict) and _nonempty_str(icon.get('src'))
                                        for icon in icons))
    )


class _ManifestMarkupParser(_MarkupParser):
    def __init__(self):
        super().__init__()
        self.base_href = None
        self.links = []

    def handle_starttag(self, tag, attrs):
        super().handle_starttag(tag, attrs)
        if (tag not in ('base', 'link') or self._inert
                or self._open.get('svg') or self._open.get('math')):
            return
        href = next((value or '' for name, value in attrs if name == 'href'), None)
        if tag == 'base' and self.base_href is None:
            self.base_href = href
        if tag == 'link' and href:
            rel = next((value or '' for name, value in attrs if name == 'rel'), '')
            if 'manifest' in _HTML_SPACE.split(rel.lower()):
                self.links.append(href)


def _manifest_link_digests(page):
    with page.path.open('rb') as stream:
        html = stream.read(_HTML_BYTE_LIMIT)
    if b'manifest' not in html.lower():
        return
    parser = _ManifestMarkupParser()
    try:
        parser.feed(html.decode('utf-8', errors='replace'))
        parser.close()
        base = urljoin(page.url, parser.base_href) if parser.base_href else page.url
        page_origin = origin(page.url)
    except (AssertionError, ValueError):
        return
    for href in parser.links:
        try:
            target = normalize_url(urljoin(base, href))
            if origin(target) == page_origin:
                yield sha256(target.encode()).hexdigest()
        except ValueError:
            continue


def _kubernetes_deployment(doc, _artifact):
    spec = _child(doc, 'spec')
    pod = _child(_child(spec, 'template'), 'spec')
    if (doc.get('apiVersion') == 'apps/v1' and doc.get('kind') == 'Deployment'
            and _nonempty_str(_child(doc, 'metadata').get('name'))
            and isinstance(spec.get('selector'), dict) and isinstance(pod.get('containers'), list)
            and pod['containers'] and all(isinstance(item, dict) and _nonempty_str(item.get('name'))
                                          for item in pod['containers'])):
        return None,


def _cyclonedx(doc, _artifact):
    version = doc.get('specVersion')
    if (doc.get('bomFormat') == 'CycloneDX' and isinstance(version, str)
            and re.fullmatch(r'[1-9][0-9]*\.[0-9]+', version) and type(doc.get('version')) is int
            and doc['version'] >= 1):
        return version,


def _spdx(doc, _artifact):
    version = doc.get('spdxVersion')
    if (isinstance(version, str) and (match := _SPDX_VERSION.fullmatch(version))
            and doc.get('SPDXID') == 'SPDXRef-DOCUMENT' and doc.get('dataLicense') == 'CC0-1.0'
            and _nonempty_str(doc.get('documentNamespace'))):
        return match[1],


def _oci_image(doc, _artifact):
    config = _child(doc, 'config')
    digest = config.get('digest')
    if (doc.get('schemaVersion') == 2 and doc.get('mediaType') == _OCI_MANIFEST
            and config.get('mediaType') == 'application/vnd.oci.image.config.v1+json'
            and isinstance(digest, str) and re.fullmatch(r'sha256:[0-9a-f]{64}', digest)
            and type(config.get('size')) is int and config['size'] > 0
            and isinstance(doc.get('layers'), list)):
        return None,


def _saml(doc, _artifact):
    if doc.tag != _SAML_METADATA + 'EntityDescriptor' or not _nonempty_str(doc.get('entityID')):
        return None
    for descriptor in doc:
        if (descriptor.tag in (_SAML_METADATA + 'IDPSSODescriptor', _SAML_METADATA + 'SPSSODescriptor')
                and _SAML_PROTOCOL in descriptor.get('protocolSupportEnumeration', '').split()):
            return '2.0',


def _soap(namespace, version):
    def match(doc, _artifact):
        if doc.tag == f'{{{namespace}}}Envelope' and doc.find(f'{{{namespace}}}Body') is not None:
            return version,
    return match


def _atom_feed(doc, _artifact):
    if doc.tag == _ATOM + 'feed' and all(_nonempty_str(doc.findtext(_ATOM + key))
                                          for key in ('title', 'id', 'updated')):
        return '1.0',


def _rss_feed(doc, _artifact):
    channel = doc.find('channel')
    if (doc.tag == 'rss' and doc.get('version') == '2.0' and channel is not None
            and all(_nonempty_str(channel.findtext(key)) for key in ('title', 'link', 'description'))):
        return '2.0',


def _root_response(artifact):
    return artifact.source in ('http', 'har') and urlsplit(artifact.url).path in ('', '/')


def _database_release(value, pattern=_DATABASE_RELEASE):
    return isinstance(value, str) and len(value) <= 80 and pattern.fullmatch(value)


def _search_info(distribution, tagline):
    def match(doc, artifact):
        if not _root_response(artifact) or doc.get('tagline') != tagline:
            return None
        metadata = _child(doc, 'version')
        if metadata.get('distribution') != distribution:
            return None
        cluster = doc.get('cluster_uuid')
        version = metadata.get('number')
        if (isinstance(cluster, str) and _CLUSTER_UUID.fullmatch(cluster)
                and _nonempty_str(doc.get('cluster_name')) and _nonempty_str(doc.get('name'))
                and _database_release(metadata.get('lucene_version')) and _database_release(version)):
            return version,
    return match


def _couchdb_info(doc, artifact):
    version = doc.get('version')
    if (_root_response(artifact) and doc.get('couchdb') == 'Welcome'
            and _child(doc, 'vendor').get('name') == 'The Apache Software Foundation'
            and _database_release(version)):
        return version,


def _declared_endpoint(value, schemes, paths):
    if not _nonempty_str(value) or len(value) > 1024 or any(char.isspace() for char in value):
        return False
    try:
        endpoint = urlsplit(value)
        return (endpoint.scheme in schemes and bool(endpoint.hostname) and endpoint.username is None
                and endpoint.port != 0
                and not endpoint.query and not endpoint.fragment and endpoint.path in paths)
    except ValueError:
        return False


def _neo4j_info(doc, artifact):
    version = doc.get('neo4j_version')
    if (_root_response(artifact) and doc.get('neo4j_edition') in ('community', 'enterprise')
            and _database_release(version, _NEO4J_RELEASE)
            and _declared_endpoint(doc.get('bolt_direct'), ('bolt', 'bolt+s', 'bolt+ssc'), ('', '/'))
            and any(_declared_endpoint(doc.get(field), ('http', 'https'), (path,))
                    for field, path in (('transaction', '/db/{databaseName}/tx'),
                                        ('query', '/db/{databaseName}/query/v2')))):
        return version,


JSON_SIGNATURES = (
    Signature('Elasticsearch', 'database', 'Elasticsearch cluster information response and declared version',
              'https://www.elastic.co/docs/api/elasticsearch/operation/operation-info',
              _search_info(None, 'You Know, for Search'),
              'A compatible API or replay can present the same cluster information.', 'Search engines'),
    Signature('OpenSearch', 'database', 'OpenSearch cluster information response and distribution',
              'https://docs.opensearch.org/latest/api-reference/cluster-api/info/',
              _search_info('opensearch', 'The OpenSearch Project: https://opensearch.org/'),
              'A compatible API or replay can present the same cluster information.', 'Search engines'),
    Signature('Apache CouchDB', 'database', 'CouchDB root response welcome, vendor and version',
              'https://docs.couchdb.org/en/stable/api/server/common.html', _couchdb_info,
              'A mirror can serve a copy of the root API response.', 'Document databases'),
    Signature('Neo4j', 'database', 'Neo4j Discovery API response with declared Bolt and HTTP endpoints',
              'https://neo4j.com/docs/http-api/current/endpoints/', _neo4j_info,
              'A mirror can serve a copy of the discovery response.', 'Graph databases'),
    Signature('OpenAPI', 'api', 'OpenAPI document with specification version and API description',
              'https://spec.openapis.org/oas/v3.1.1.html', _openapi,
              'Example API descriptions establish the format of the artifact.', 'HTTP APIs'),
    Signature('OpenAPI', 'api', 'Swagger 2.0 document with API description and paths',
              'https://spec.openapis.org/oas/v2.0.html', _swagger,
              'Example API descriptions establish the format of the artifact.', 'Swagger 2.0'),
    Signature('JSON:API', 'api', 'JSON:API media type and response structure',
              'https://jsonapi.org/format/1.1/', _json_api,
              'A proxy can forward a conforming document from another service.', 'HTTP APIs'),
    Signature('OpenID Connect', 'identity', 'OpenID Provider discovery metadata',
              'https://openid.net/specs/openid-connect-discovery-1_0.html', _openid,
              'Discovery metadata can be mirrored by a documentation site.', 'OAuth 2.0'),
    Signature('AsyncAPI', 'api', 'AsyncAPI specification version and structured API description',
              'https://www.asyncapi.com/docs/reference/specification/v3.0.0', _asyncapi,
              'A published specification may be an example.', 'Event-driven API descriptions'),
    Signature('OAuth 2.0', 'identity', 'OAuth authorization server metadata at its issuer-derived URL',
              'https://www.rfc-editor.org/rfc/rfc8414.html', _oauth_metadata,
              'Metadata may be served for an upstream authorization service.', 'Authorization metadata'),
    Signature('JSON Feed', 'web_standard', 'JSON Feed version identifier and typed channel items',
              'https://www.jsonfeed.org/version/1.1/', _json_feed,
              'A saved feed may be an example or a mirror.', 'Content syndication'),
    Signature('Web App Manifest', 'web_standard', 'Web App Manifest media type or extension and JSON members',
              'https://www.w3.org/TR/appmanifest/', _web_manifest,
              'An illustrative manifest does not establish app installability.', 'Progressive Web Apps'),
    Signature('Kubernetes', 'orchestration', 'Declared Kubernetes apps/v1 Deployment manifest',
              'https://kubernetes.io/docs/concepts/workloads/controllers/deployment/', _kubernetes_deployment,
              'A published manifest does not identify what runs the site.', 'Container orchestration'),
    Signature('CycloneDX', 'software_inventory', 'CycloneDX bill of materials format and specification version',
              'https://cyclonedx.org/docs/1.6/json/', _cyclonedx,
              'The BOM may describe another project.', 'SBOM'),
    Signature('SPDX', 'software_inventory', 'SPDX document identity, namespace and specification version',
              'https://spdx.github.io/spdx-spec/v2.3.1/document-creation-information/', _spdx,
              'The BOM may describe another project.', 'SBOM'),
    Signature('OCI Image Manifest', 'container', 'OCI image manifest media type and typed image config',
              'https://github.com/opencontainers/image-spec/blob/main/manifest.md', _oci_image,
              'A published image does not identify the runtime of the site.', 'OCI image format'),
)
XML_SIGNATURES = (
    Signature('Atom', 'web_standard', 'Atom feed namespace and required channel metadata',
              'https://www.rfc-editor.org/rfc/rfc4287.html', _atom_feed,
              'A mirror can republish a feed.', 'Content syndication'),
    Signature('RSS', 'web_standard', 'RSS 2.0 root and required channel elements',
              'https://www.rssboard.org/rss-specification', _rss_feed,
              'A mirror can republish a feed.', 'Content syndication'),
    Signature('SAML', 'identity', 'SAML 2.0 entity metadata and declared SSO role',
              'https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf', _saml,
              'Federation settings may be published by a different authority.', 'SSO'),
    Signature('SOAP', 'api', 'SOAP 1.1 envelope namespace and Body element',
              'https://www.w3.org/TR/2000/NOTE-SOAP-20000508/', _soap('http://schemas.xmlsoap.org/soap/envelope/', '1.1'),
              'A stored example demonstrates the envelope format.', 'XML'),
    Signature('SOAP', 'api', 'SOAP 1.2 envelope namespace and Body element',
              'https://www.w3.org/TR/soap12-part1/', _soap('http://www.w3.org/2003/05/soap-envelope', '1.2'),
              'A stored example demonstrates the envelope format.', 'XML'),
)


class StructuredArtifactAnalyzer(BaseAnalyzer):
    def __init__(self):
        self._linked_manifest_ids = set()
        self._linked_map_ids = set()

    def prepare(self, store):
        self._linked_manifest_ids.clear()
        self._linked_map_ids.clear()
        references = getattr(store, 'references', ())
        map_refs = [ref for ref in references if ref['kind'] in _MAP_REFERENCES]
        if map_refs:
            self._prepare_source_maps(store.items, map_refs)
        refs = [ref for ref in references if ref['kind'] == 'link']
        if not refs:
            return
        candidates = defaultdict(set)
        for artifact in store.items:
            digest = getattr(artifact, 'url_digest', None)
            if digest and artifact.source in ('http', 'har') and self.supports(artifact):
                candidates[artifact.endpoint.key, digest].add(artifact.id)
        possible = defaultdict(set)
        for ref in refs:
            if (ref['serviceId'], ref['urlSha256']) in candidates:
                possible[ref['sourceArtifact']].add(ref['urlSha256'])
        for page in store.items:
            if (page.id not in possible or page.role != 'primary' or not page.complete
                    or page.source not in ('http', 'har') or not 200 <= page.status < 300
                    or page.mime.split(';', 1)[0] not in _HTML_MIME):
                continue
            for digest in possible[page.id].intersection(_manifest_link_digests(page)):
                self._linked_manifest_ids.update(candidates[page.endpoint.key, digest])

    def _prepare_source_maps(self, artifacts, refs):
        primary = {item.id: item for item in artifacts
                   if item.role == 'primary' and item.source in ('http', 'har') and item.complete
                   and 200 <= item.status < 300 and item.status != 206}
        candidates = defaultdict(list)
        for artifact in primary.values():
            digest = getattr(artifact, 'url_digest', None)
            if digest and _map_location(artifact):
                candidates[artifact.endpoint.key, digest].append(artifact)
        directives = {}
        for ref in refs:
            source = primary.get(ref['sourceArtifact'])
            if source is None or _artifact_kind(source) not in ('js', 'css'):
                continue
            targets = candidates.get((source.endpoint.key, ref['urlSha256']))
            if not targets:
                continue
            if ref['kind'] == 'source-map':
                if source.id not in directives:
                    directives[source.id] = _map_directive_digest(source)
                if directives[source.id] != ref['urlSha256']:
                    continue
            for artifact in targets:
                if origin(source.url) == origin(artifact.url):
                    self._linked_map_ids.add(artifact.id)

    def supports(self, a):
        if a.role != 'primary' or not a.complete or not 200 <= a.status < 300 or a.status == 206:
            return False
        mime = a.mime.split(';', 1)[0]
        return (mime in ('application/json', 'application/xml', 'text/xml')
                or (mime.endswith(('+json', '+xml')) and not mime.startswith('application/vnd.techstack.')
                    and mime != 'application/xhtml+xml')
                or _map_location(a)
                or (mime == 'application/octet-stream' and urlsplit(a.url).path.lower().endswith('.webmanifest')))

    def analyze(self, a, emit):
        with a.path.open('rb') as stream:
            raw = stream.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            return
        try:
            text = raw.decode('utf-8-sig')
            if a.mime.split(';', 1)[0].endswith('xml'):
                if '<!DOCTYPE' in text:
                    return
                document = ElementTree.fromstring(text)
                signatures = XML_SIGNATURES
            else:
                document = json.loads(text)
                if not isinstance(document, dict):
                    return
                if _map_location(a) and _regular_source_map(document):
                    method = ('Source map v3 referenced by a saved JavaScript or CSS artifact'
                              if a.id in self._linked_map_ids else
                              'Source map v3 with sources, names and encoded mappings')
                    emit('Source Map', '3', 'likely', 'Structured artifact: ' + method, 'build_tools')
                    return
                signatures = JSON_SIGNATURES
        except (ValueError, RecursionError, ElementTree.ParseError):
            return
        for rule in signatures:
            result = rule.match(document, a)
            if result is not None:
                version, = result
                emit(rule.name, version, rule.confidence, f'Structured artifact: {rule.method}', rule.category)
        if (getattr(a, 'id', None) in self._linked_manifest_ids and isinstance(document, dict)
                and _linked_manifest_members(document)):
            emit('Web App Manifest', None, 'likely',
                 'Structured artifact: HTML rel=manifest link and matching JSON members', 'web_standard')
