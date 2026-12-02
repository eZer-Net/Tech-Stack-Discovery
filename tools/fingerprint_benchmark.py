"""Replay the curated offline fingerprints benchmark through the HAR workflow."""

import argparse
from base64 import b64encode
import contextlib
import io
import json
import tempfile
import time
from pathlib import Path

from techfingerprint.app.cli import main as run_cli


DEFAULT_FIXTURE = Path(__file__).resolve().parents[1] / 'tests/fixtures/fingerprint_benchmark.json'
ORIGIN = 'https://example.test'


def replay(sample, directory):
    url = ORIGIN + sample.get('path', '/artifact')
    headers = sample['headers']
    headers = headers.items() if isinstance(headers, dict) else headers
    body = sample['body']
    content = {'mimeType': sample['mime'], 'text': body}
    if isinstance(body, bytes):
        content.update(text=b64encode(body).decode('ascii'), encoding='base64')
    exchange = {
        'request': {'url': url},
        'response': {
            'status': 200,
            'headers': [{'name': name, 'value': value} for name, value in headers],
            'content': content,
        },
    }
    root = Path(directory)
    capture = root / 'capture.har'
    capture.write_text(json.dumps({'log': {'entries': [exchange]}}), encoding='utf-8')
    console = io.StringIO()
    with contextlib.redirect_stdout(console):
        status = run_cli(['--har', str(capture), '--har-origin', ORIGIN, '--results-dir', str(root)])
    if status:
        raise RuntimeError(console.getvalue())
    report, = root.glob('*/technologies.json')
    rows = json.loads(report.read_text(encoding='utf-8'))['technologies']
    journal = report.parent / 'logs/evidence/evidence.jsonl'
    evidence = [json.loads(line) for line in journal.read_text(encoding='utf-8').splitlines()] if journal.exists() else []
    return {row['name']: row for row in rows}, evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument('--check', action='store_true', help='Exit nonzero on detection, version or provenance mismatches.')
    options = parser.parse_args()
    samples = json.loads(options.fixture.read_text(encoding='utf-8'))['rows']
    observed = expected = 0
    missing, unwanted, versions, detectors = {}, {}, {}, {}
    negative_checks = false_positives = 0
    version_checks = version_matches = detector_checks = detector_matches = 0
    start = time.perf_counter()
    for sample in samples:
        with tempfile.TemporaryDirectory(prefix='fingerprint-benchmark-') as directory:
            found, _ = replay(sample, directory)
        want = set(sample['expected'])
        expected += len(want)
        observed += len(want & found.keys())
        if want - found.keys():
            missing[sample['label']] = sorted(want - found.keys())
        negative = set(sample['excluded'])
        negative_checks += len(negative)
        invalid = found.keys() & negative
        false_positives += len(invalid)
        if invalid:
            unwanted[sample['label']] = sorted(invalid)
        for name, wanted in sample.get('versions', {}).items():
            version_checks += 1
            actual = found.get(name, {}).get('version')
            if name in found and actual == wanted:
                version_matches += 1
            else:
                versions.setdefault(sample['label'], {})[name] = actual
        for name, expected_method in sample.get('detectors', {}).items():
            detector_checks += 1
            source = found.get(name, {}).get('source', '').splitlines()
            labels = ('Where detected: ', 'Detected by: ', 'Detection method: ')
            if (len(source) == len(labels) and all(line.startswith(label) for line, label in zip(source, labels))
                    and expected_method in source[2]):
                detector_matches += 1
            else:
                detectors.setdefault(sample['label'], {})[name] = source
    elapsed_ms = (time.perf_counter() - start) * 1000
    print(json.dumps({'samples': len(samples), 'expected': expected, 'observed': observed,
                      'negative_checks': negative_checks, 'false_positives': false_positives,
                      'judged_precision': round(observed / (observed + false_positives), 4)
                      if observed + false_positives else None,
                      'judged_recall': round(observed / expected, 4) if expected else None,
                      'version_checks': version_checks, 'version_matches': version_matches,
                      'detector_checks': detector_checks, 'detector_matches': detector_matches,
                      'missing': missing, 'excluded_observed': unwanted, 'version_mismatches': versions,
                      'detector_mismatches': detectors, 'elapsed_ms': round(elapsed_ms, 2)}, indent=2))
    return int(options.check and bool(missing or unwanted or versions or detectors))


if __name__ == '__main__':
    raise SystemExit(main())
