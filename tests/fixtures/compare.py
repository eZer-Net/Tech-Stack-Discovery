"""Canonical before/after comparison of the golden fixture outputs.

Functional outputs (request order, journals, reports) must be identical
after normalization of volatile fields (ISO timestamps, scan folder
names, timing keys); the console text must match under the same
normalization — the only permitted difference is the timestamped scan
folder path.
"""
import json
import re
from pathlib import Path

JOURNALS = ('request-order.txt', 'artifacts__references.jsonl',
            'artifacts__inventory.jsonl', 'artifacts__http__exchanges.jsonl',
            'evidence__evidence.jsonl', 'pipeline-events.jsonl',
            'analyzer-events.jsonl', 'scope.jsonl', 'tools.json')

VOLATILE = re.compile(
    r'("(?:startedAt|finishedAt|capturedAt|timestamp|createdAt|durationMs|elapsedMs|started_ts|finished_ts|ts)"\s*:\s*)("[^"]*"|[\d.]+)'
    r'|scan-\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}[^"\s]*'
)

# Console text also carries absolute workspace paths (Configuration /
# Report / Logs lines). They are machine-specific, so any path ending in
# the known file/dir names is masked for text comparison.
TEXT_PATHS = re.compile(
    r'(?:(?:/[^\s:"|]+)+)/(settings\.json|technologies\.json)|(?:(?:/[^\s:"|]+)+)/(?=logs\b)')


def _mask_path(match) -> str:
    name = match[1] or 'logs'
    return f'«scan»/{name}'


def canon_text(text: str) -> str:
    return VOLATILE.sub(r'\1«v»', TEXT_PATHS.sub(_mask_path, text))

RUN_DROP = {'startedAt', 'finishedAt', 'durationMs', 'elapsedMs', 'createdAt'}


def canon_jsonl(text: str) -> str:
    lines = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            lines.append(json.dumps(json.loads(line), sort_keys=True, ensure_ascii=False))
        except json.JSONDecodeError:
            lines.append(line)
    return VOLATILE.sub(r'\1«v»', '\n'.join(lines))


def norm_tree(obj):
    """Canonicalize recursively; drop timing keys in run.json."""
    if isinstance(obj, dict):
        return {key: norm_tree(value) for key, value in obj.items()
                if key not in RUN_DROP}
    if isinstance(obj, list):
        return [norm_tree(item) for item in obj]
    if isinstance(obj, str):
        return VOLATILE.sub(r'\1«v»', obj)
    return obj


def canonical(path: Path) -> str:
    text = path.read_text()
    if path.suffix == '.jsonl':
        return canon_jsonl(text)
    if path.suffix == '.json':
        return json.dumps(norm_tree(json.loads(text)), sort_keys=True, ensure_ascii=False)
    return canon_text(text)


def compare(golden: Path, actual: Path) -> list[str]:
    """Return a list of difference descriptions; empty means identical."""
    problems = []
    for name in JOURNALS:
        g, a = golden / name, actual / name
        if not g.exists() and not a.exists():
            continue
        if not g.exists() or not a.exists():
            problems.append(f'{name}: missing on one side (golden={g.exists()}, actual={a.exists()})')
            continue
        if canonical(g) != canonical(a):
            problems.append(f'{name}: differs')
    for name in ('technologies.json', 'run.json'):
        if canonical(golden / name) != canonical(actual / name):
            problems.append(f'{name}: differs')
    console = canonical(golden / 'console.txt') != canonical(actual / 'console.txt')
    if console:
        problems.append('console.txt: differs beyond volatile normalization')
    return problems
