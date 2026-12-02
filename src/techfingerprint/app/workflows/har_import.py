"""Offline HAR ingestion workflow: captured responses through the common
artifact and evidence stores, then analysis and reporting without network."""
import json, base64, binascii
import re
from urllib.parse import urlsplit
from techfingerprint.shared.models import AssetRecord, AssetReport, ServiceEndpoint
from techfingerprint.infrastructure.workspace import create_workspace, initialize_workspace
from techfingerprint.shared.urls import normalize_url, origin, public_url
from dataclasses import replace
from techfingerprint.services.artifacts import SourceMapExtractor, load_catalog, write_catalog_comparison
from techfingerprint.services.analysis import prepare_results
from techfingerprint.services.collection import DiscoveryEngine
from techfingerprint.app.wiring import build_services, report_engine, technology_engine
from techfingerprint.infrastructure.runtime.runner import CommandRunner
from techfingerprint.infrastructure.filesystem.io import write_json
from techfingerprint.ui.views import stages

_COOKIE_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}")


def _response_cookie_names(response):
    cookies = response.get('cookies')
    if not isinstance(cookies, list):
        return ()
    return tuple(dict.fromkeys(
        entry['name'] for entry in cookies[:128] if isinstance(entry, dict)
        and isinstance(entry.get('name'), str) and _COOKIE_NAME.fullmatch(entry['name'])
    ))


def import_capture(path, selected, base, policy, *, path_catalog=None):
    p = urlsplit(selected)
    if p.scheme not in ('http', 'https') or p.path not in ('', '/') or p.query or p.fragment:
        raise ValueError('HAR origin must be exact HTTP(S) origin')
    selected = normalize_url(selected)
    wanted = origin(selected)
    if path.stat().st_size > 50 * 1024 * 1024:
        raise ValueError('HAR exceeds 50 MiB')
    doc = json.loads(path.read_text())
    log = doc.get('log') if isinstance(doc, dict) else None
    entries = log.get('entries') if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise ValueError('Invalid HAR')
    catalog = load_catalog(path_catalog) if path_catalog is not None else None
    asset = AssetRecord(1, selected, 'url')
    ep = ServiceEndpoint(asset, selected)
    report = AssetReport([asset])
    ws = create_workspace(base, report)
    initialize_workspace(ws, raw_input={'har': path.name}, normalized_report=report, source='har')
    services = build_services(ws, policy, runner=CommandRunner())
    store, events = services.store, services.events
    discovery = DiscoveryEngine()
    total = 0
    matched = 0
    observed_paths = {}
    for entry in entries:
        try:
            url = entry['request']['url']
            response = entry['response']
            status = response['status']
            if origin(url) != wanted or type(status) is not int:
                continue
        except (KeyError, TypeError, ValueError):
            continue
        matched += 1
        headers = {}
        for h in response.get('headers', []) if isinstance(response.get('headers'), list) else []:
            if isinstance(h, dict) and isinstance(h.get('name'), str) and isinstance(h.get('value'), str):
                headers.setdefault(h['name'].lower(), []).append(h['value'])
        content = response.get('content')
        content = content if isinstance(content, dict) else {}
        mime = str(content.get('mimeType', 'application/octet-stream')).split(';')[0].lower()
        raw = content.get('text')
        complete = isinstance(raw, str) and content.get('encoding') in (None, '', 'base64')
        try:
            body = (base64.b64decode(raw, validate=True) if content.get('encoding') == 'base64' else raw.encode()) if complete else b''
        except (ValueError, binascii.Error):
            body = b''
            complete = False
        cap = min(policy.max_artifact_bytes, policy.max_total_bytes_per_asset - total)
        if len(body) > cap:
            body = body[:cap]
            complete = False
        total += len(body)
        a = store.save(ep, url, status, headers, mime, body, 0, complete=complete and status != 206,
                       source='har', har_cookie_names=_response_cookie_names(response),
                       protocol_version=response.get('httpVersion') if isinstance(response.get('httpVersion'), str) else None)
        method = entry['request'].get('method')
        method = method if method in ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'CONNECT', 'TRACE') else 'unknown'
        resource_path = urlsplit(url).path or '/'
        observed = observed_paths.setdefault(resource_path, {'statuses': set(), 'count': 0})
        observed['statuses'].add(status)
        observed['count'] += 1
        events.captured({'artifactId': a.id, 'url': public_url(url), 'method': method, 'statusCode': status, 'queryPresent': bool(urlsplit(url).query), 'complete': a.complete, 'source': 'har'})
        used, _ = SourceMapExtractor().extract(a, store, policy, policy.max_total_bytes_per_asset - total)
        total += used
        if complete and 200 <= status < 300:
            refs, _ = discovery.extract(url, mime, body.decode(errors='replace'), headers, policy.max_references_per_artifact)
            for target, kind, _ in refs:
                store.reference(a, target, kind, 'offline-observation', 1)
        if total >= policy.max_total_bytes_per_asset:
            break
    if not matched:
        raise ValueError('No captured responses match selected origin')
    catalog_matches = write_catalog_comparison(ws.artifacts / 'path-catalog-matches.json', catalog, observed_paths) if catalog is not None else None
    evidence = services.evidence
    engine = technology_engine(replace(policy, offline_tools=False), store, evidence, ws, {}, CommandRunner())
    engine.analyze()
    count = report_engine(ws, prepare_results(evidence, store)).write()
    write_json(ws.logs / 'run.json', {'mode': 'offline-har', 'coverage': 'partial', 'networkRequests': 0, 'matchedResponses': matched, 'distinctCapturedPaths': len(observed_paths), 'pathCatalogMatches': catalog_matches, 'artifactCount': len(store.items), 'technologiesCount': count})
    stages.offline_har_report(['Network requests: 0', f'Captured responses: {matched}', f'Distinct captured paths: {len(observed_paths)}', *([f'Catalog matches: {catalog_matches}'] if catalog_matches is not None else []), f'Technologies: {count}', str(ws.final_report)])
    return 0
