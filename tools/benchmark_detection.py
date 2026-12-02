"""Measure offline analyzer time over a fixed synthetic corpus."""

import json
import statistics
import tempfile
import time
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

from techfingerprint.services import analysis


CORPUS = (
    ('index.html', 'text/html', b'<div x-data="{}" x-show="ready">page</div><p>example</p>' * 40),
    ('app.js', 'application/javascript', b'/*! jQuery v3.7.1 */\n' + b'const entry = { ready: true };\n' * 1400),
    ('site.css', 'text/css', b'/*! tailwindcss v4.1.0 | MIT License | https://tailwindcss.com */\n' + b'.entry { color: #123; }\n' * 400),
    ('data.json', 'application/json', b'{"openapi":"3.1.0","info":{"title":"Example","version":"1"},"paths":{}}'),
    ('app.webmanifest', 'application/manifest+json', b'{"name":"Demo","start_url":"/","display":"standalone"}'),
    ('service.xml', 'application/soap+xml',
     b'<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope"><Body/></Envelope>'),
    ('package-lock.json', 'application/json',
     b'{"lockfileVersion":3,"packages":{"":{"dependencies":{"vite":"^5"}},"node_modules/vite":{"version":"5.4.2"}}}'),
    ('opaque.json', 'application/json', b'{"sample":"' + b'x' * 12000 + b'"}'),
)
HEADERS = {'server': ['nginx'], 'cf-ray': ['abc-DFW'], 'cf-cache-status': ['HIT']}


def main():
    init_start = time.perf_counter()
    registry = analysis.AnalyzerRegistry()
    registry_init_ms = (time.perf_counter() - init_start) * 1000
    project_headers = getattr(analysis, 'match_header_signatures', lambda _: ())
    with tempfile.TemporaryDirectory() as directory:
        artifacts = []
        for filename, mime, body in CORPUS:
            path = Path(directory) / filename
            path.write_bytes(body)
            artifacts.append(SimpleNamespace(
                path=path, mime=mime, status=200, url='https://example.test/' + filename,
                role='primary', complete=True, text=path.read_text, source='har',
                headers=HEADERS, security={}, protocol_version=None, header_evidence=(),
                content_digest=sha256(body).hexdigest(),
            ))

        def read_corpus():
            count = 0

            def emit(*_):
                nonlocal count
                count += 1

            for _ in range(20):
                for artifact in artifacts:
                    artifact.header_evidence = project_headers(HEADERS)
                    for analyzer in registry.generic:
                        if analyzer.supports(artifact):
                            analyzer.analyze(artifact, emit)
            return count

        read_corpus()
        samples = []
        for _ in range(9):
            start = time.perf_counter()
            evidence = read_corpus()
            samples.append((time.perf_counter() - start) * 1000)
    print(json.dumps({
        'artifacts_per_sample': len(CORPUS) * 20,
        'body_bytes_per_sample': sum(len(row[2]) for row in CORPUS) * 20,
        'evidence_per_sample': evidence,
        'samples': len(samples),
        'registry_init_ms': round(registry_init_ms, 2),
        'median_ms': round(statistics.median(samples), 2),
        'max_ms': round(max(samples), 2),
    }))


if __name__ == '__main__':
    main()
