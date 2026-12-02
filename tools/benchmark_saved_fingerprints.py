"""Replay independently labelled public files, HARs and saved scan inventories."""

import argparse
from ast import literal_eval
from base64 import b64encode
from collections import defaultdict
import contextlib
from dataclasses import asdict
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace

from techfingerprint.app.cli import main as run_cli
from techfingerprint.infrastructure.configuration.settings import CollectionPolicy
from techfingerprint.services.analysis import EvidenceStore, TechnologyEngine, match_header_signatures
from techfingerprint.services.analysis.aggregator import EvidenceAggregator, canonical_name
from techfingerprint.services.artifacts.store import Artifact
from techfingerprint.shared.models import AssetRecord, ServiceEndpoint
from techfingerprint.shared.urls import normalize_url, origin
from tools.fingerprint_benchmark import replay


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'tests/fixtures/public_artifact_benchmark.json'


def _rows(path):
    if path.is_file():
        return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line]
    return []


def _read_blob(root, row):
    blob = (root / row['localPath']).resolve()
    if not blob.is_relative_to(root.resolve()):
        raise ValueError(f'Artifact outside inventory root: {row["id"]}')
    body = blob.read_bytes()
    if sha256(body).hexdigest() != row['sha256']:
        raise ValueError(f'Unexpected artifact digest: {row["id"]}')
    return blob, body


def _exchange_queries(root):
    queries = defaultdict(set)
    for exchange in _rows(root / 'http/exchanges.jsonl'):
        queries[exchange['url'], exchange['status']].add(exchange.get('queryPresent'))
    return queries


def replay_inventory(run, out):
    logs = run / 'logs'
    root = logs / 'artifacts'
    assets = {row['id']: AssetRecord(row['id'], row['value'], row['type'])
              for row in json.loads((logs / 'normalized-assets.json').read_text())['assets']}
    evidence = EvidenceStore(out / 'evidence.jsonl')
    exchange_queries = _exchange_queries(root)
    inventory = _rows(root / 'inventory.jsonl')
    items = []
    endpoints = {}
    for row in inventory:
        service = row['serviceId']
        if service not in endpoints:
            # ServiceId содержит канонический origin родительского сервиса,
            # в том числе у сохранённых внешних dependencies.
            scheme, host, port = literal_eval(service.partition(':')[2])
            netloc = f'[{host}]' if ':' in host else host
            endpoint = ServiceEndpoint(assets[row['assetId']], f'{scheme}://{netloc}:{port}',
                                       row['port'])
            if endpoint.key != service:
                raise ValueError(f'Unexpected service identity in {run.name}')
            endpoints[service] = endpoint
        blob, _ = _read_blob(root, row)
        headers = row['headers']
        source, role = row['source'], row.get('role', 'primary')
        has_query = exchange_queries[row['url'], row['statusCode']]
        url_digest = (sha256(normalize_url(row['url']).encode()).hexdigest()
                      if has_query == {False} and ('json' in row['contentType']
                                                   or row.get('type') == 'source-maps') else None)
        items.append(Artifact(row['id'], endpoints[service], row['url'], row['contentType'],
                              row['statusCode'], blob, row['depth'], headers, row['complete'],
                              row.get('securityObservation', {}), source, row.get('httpVersion'), role,
                              match_header_signatures(headers)
                              if source in ('http', 'har') and role == 'primary' else (),
                              content_digest=row['sha256'], url_digest=url_digest))
    store = SimpleNamespace(items=items, references=_rows(root / 'references.jsonl'),
                            forms=_rows(root / 'forms.jsonl'))
    TechnologyEngine(store, evidence, CollectionPolicy(offline_tools=False), None, out).analyze()
    report, _ = EvidenceAggregator().aggregate(evidence.items, inventory=inventory, references=store.references)
    return {row['name']: row for row in report}, len(items), [asdict(row) for row in evidence.items]


def _artifact(sample, source, directory):
    body = source.read_bytes()
    if sha256(body).hexdigest() != sample['sha256']:
        raise ValueError(f'Unexpected public artifact digest: {sample["label"]}')
    found, evidence = replay({'body': body, 'path': sample['url_path'],
                              'mime': sample['mime'], 'headers': {}}, directory)
    return found, 1, evidence


def _har(source, selected, directory):
    with contextlib.redirect_stdout(io.StringIO()):
        status = run_cli(['--har', str(source), '--har-origin', selected, '--results-dir', str(directory)])
    if status:
        raise ValueError(f'HAR replay failed: {source.name}')
    report, = directory.glob('*/technologies.json')
    rows = json.loads(report.read_text())['technologies']
    count = json.loads((report.parent / 'logs/run.json').read_text())['artifactCount']
    evidence = _rows(report.parent / 'logs/evidence/evidence.jsonl')
    return {row['name']: row for row in rows}, count, evidence


def _inventory_har(run, selected, directory):
    root = run / 'logs/artifacts'
    exchanges = defaultdict(set)
    for row in _rows(root / 'http/exchanges.jsonl'):
        exchanges[row['url'], row['status']].add((row.get('queryPresent'), row.get('method')))
    selected_origin = origin(selected)
    entries = []
    for row in _rows(root / 'inventory.jsonl'):
        url, status = row['url'], row['statusCode']
        variants = exchanges[url, status]
        if (row['source'] not in ('http', 'har') or row.get('role', 'primary') != 'primary'
                or origin(url) != selected_origin or {flag for flag, _ in variants} != {False}):
            continue
        content = {'mimeType': row['contentType']}
        if row['complete']:
            _, body = _read_blob(root, row)
            content.update(encoding='base64', text=b64encode(body).decode('ascii'))
        headers = [{'name': name, 'value': value} for name, values in row['headers'].items() for value in values]
        request = {'url': url}
        if len(variants) == 1:
            method = next(iter(variants))[1]
            if method:
                request['method'] = method
        entries.append({'request': request, 'response': {'status': status, 'headers': headers,
                        'httpVersion': row.get('httpVersion'), 'content': content}})
    capture = directory / 'inventory.har'
    capture.write_text(json.dumps({'log': {'version': '1.2', 'entries': entries}}), encoding='utf-8')
    return _har(capture, selected, directory)


def benchmark(cases, artifact_root, scan_root):
    results = {}
    for case in cases:
        label = case['label']
        if label in results:
            raise ValueError(f'Duplicate benchmark case: {label}')
        kind = case['kind']
        root = scan_root if kind in ('inventory', 'inventory-har') else artifact_root
        source = root / case['path']
        start = time.perf_counter()
        with tempfile.TemporaryDirectory(prefix='saved-benchmark-') as directory:
            directory = Path(directory)
            if kind == 'inventory':
                found, count, evidence = replay_inventory(source, directory)
            elif kind == 'inventory-har':
                found, count, evidence = _inventory_har(source, case['origin'], directory)
            elif kind == 'artifact':
                found, count, evidence = _artifact(case, source, directory)
            elif kind == 'har':
                found, count, evidence = _har(source, case['origin'], directory)
            else:
                raise ValueError(f'Unknown case kind: {kind}')
        wanted = {name.casefold(): name for name in case['expected']}
        negative = {name.casefold(): name for name in case['excluded']}
        found = {name.casefold(): row for name, row in found.items()}
        if wanted.keys() & negative.keys():
            raise ValueError(f'Overlapping positive and negative labels: {label}')
        observed_categories = defaultdict(set)
        for row in evidence:
            observed_categories[canonical_name(row['name']).casefold()].add(row['category'])
        categories = defaultdict(lambda: {'expected': 0, 'matched': 0})
        for name, category in case.get('categories', {}).items():
            categories[category]['expected'] += 1
            categories[category]['matched'] += category in observed_categories[name.casefold()]
        evidence_mismatches = {}
        labels = ('Where detected: ', 'Detected by: ', 'Detection method: ')
        for name, expected in case.get('evidence', {}).items():
            lines = found.get(name.casefold(), {}).get('source', '').splitlines()
            if (len(lines) != 3 or lines[:2] != [labels[0] + expected['where'], labels[1] + expected['tool']]
                    or not lines[2].startswith(labels[2]) or expected['method'] not in lines[2]):
                evidence_mismatches[name] = lines
        results[label] = {
            'kind': kind, 'artifacts': count, 'elapsed_ms': round((time.perf_counter() - start) * 1000, 2),
            'true_positives': sorted(name for key, name in wanted.items() if key in found),
            'missed': sorted(name for key, name in wanted.items() if key not in found),
            'false_positives': sorted(name for key, name in negative.items() if key in found),
            'negative_checks': len(negative),
            'versions_missed': {name: found.get(name.casefold(), {}).get('version')
                                for name, version in case.get('versions', {}).items()
                                if name.casefold() not in found or found[name.casefold()].get('version') != version},
            'versions_checked': len(case.get('versions', {})),
            'evidence_checked': len(case.get('evidence', {})),
            'evidence_mismatches': evidence_mismatches,
            'categories': dict(categories),
            'unjudged': sorted(found.keys() - wanted.keys() - negative.keys()),
        }
    return results


def summarize(results):
    true = sum(len(row['true_positives']) for row in results.values())
    missed = sum(len(row['missed']) for row in results.values())
    false = sum(len(row['false_positives']) for row in results.values())
    categories = defaultdict(lambda: {'expected': 0, 'matched': 0})
    for row in results.values():
        for category, tally in row['categories'].items():
            for key, value in tally.items():
                categories[category][key] += value
    return {
        'cases': len(results), 'artifacts': sum(row['artifacts'] or 0 for row in results.values()),
        'true_positives': true, 'missed': missed, 'false_positives': false,
        'negative_checks': sum(row['negative_checks'] for row in results.values()),
        'judged_recall': round(true / (true + missed), 4) if true + missed else None,
        'judged_precision': round(true / (true + false), 4) if true + false else None,
        'unjudged_findings': sum(len(row['unjudged']) for row in results.values()),
        'version_checks': sum(row['versions_checked'] for row in results.values()),
        'versions_missed': sum(len(row['versions_missed']) for row in results.values()),
        'evidence_checks': sum(row['evidence_checked'] for row in results.values()),
        'evidence_mismatches': sum(len(row['evidence_mismatches']) for row in results.values()),
        'categories': dict(sorted(categories.items())),
        'elapsed_ms': round(sum(row['elapsed_ms'] for row in results.values()), 2),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, default=MANIFEST)
    parser.add_argument('--artifact-root', type=Path, default=Path('/usr'))
    parser.add_argument('--scan-root', type=Path, default=ROOT / 'Results')
    parser.add_argument('--check', action='store_true', help='Fail if a labelled observation differs')
    args = parser.parse_args()
    cases = json.loads(args.manifest.read_text(encoding='utf-8'))['cases']
    results = benchmark(cases, args.artifact_root, args.scan_root)
    groups = {kind: summarize({label: row for label, row in results.items() if row['kind'] == kind})
              for kind in sorted({row['kind'] for row in results.values()})}
    print(json.dumps({'summary': groups, 'cases': results}, indent=2))
    return int(args.check and any(
        row['missed'] or row['false_positives'] or row['versions_missed'] or row['evidence_mismatches']
        or any(tally['expected'] != tally['matched'] for tally in row['categories'].values())
        for row in results.values()))


if __name__ == '__main__':
    raise SystemExit(main())
