"""Compare an existing path catalog to recorded HAR observations, never to a server."""
from pathlib import Path
from techfingerprint.infrastructure.filesystem.io import write_json


def load_catalog(path: Path) -> set[str]:
    if path.stat().st_size > 8 * 1024 * 1024:
        raise ValueError('Path catalog exceeds 8 MiB')
    result = set()
    for line in path.read_text(encoding='utf-8-sig').splitlines():
        line = line.strip()
        if not line or line.startswith('#') or len(line) > 2048:
            continue
        # Catalog entries are literal paths only; do not expand glob patterns,
        # absolute URLs, query strings or placeholders.
        if any(c.isspace() or ord(c) < 32 for c in line) or any(c in line for c in '?#*{}[]\\') or '://' in line or line.startswith('//'):
            continue
        if any(part in ('.', '..') for part in line.split('/')):
            continue
        result.add('/' + line.lstrip('/'))
    return result


def write_catalog_comparison(path: Path, catalog: set[str], observations: dict) -> int:
    matches = []
    for resource in sorted(catalog.intersection(observations)):
        seen = observations[resource]
        matches.append({'path': resource, 'statuses': sorted(seen['statuses']),
                        'successfulResponseObserved': any(200 <= s < 300 for s in seen['statuses']),
                        'capturedResponses': seen['count']})
    write_json(path, {'mode': 'offline-catalog-comparison', 'networkRequests': 0,
                      'catalogEntries': len(catalog), 'distinctCapturedPaths': len(observations),
                      'matchedPaths': len(matches), 'matches': matches,
                      'unmatchedMeaning': 'Not observed in this capture; existence unknown'})
    return len(matches)
