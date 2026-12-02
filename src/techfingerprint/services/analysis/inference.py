"""Indirect inference: a detected framework is evidence for its runtime."""
from collections import defaultdict, deque
from dataclasses import replace

from techfingerprint.services.analysis.aggregator import canonical_name
from techfingerprint.services.analysis.analyzers import IMPLICATIONS, category

IMPLIED_SOURCE = 'Inferred from a detected framework dependency'
_CLIENT_DEPENDENCIES = {('next.js', 'React'), ('nuxt', 'Vue.js')}
_SERVER_BANNERS = {'HTTP server', 'HTTP x-powered-by'}
_PACKAGE_SOURCES = ('Declared package dependency', 'Package lockfile: ', 'Package artifact digest: ', 'Syft')


def _name_key(name):
    return canonical_name(name).casefold()


def _allows_implication(parent, child, source):
    if (parent, child) in _CLIENT_DEPENDENCIES:
        return True
    if source.startswith(('Linked dependency: ', 'Retire.js')):
        return False
    # Next.js и Nuxt могут быть собраны в статический сайт.
    if parent in {'next.js', 'nuxt'} and child == 'Node.js':
        return source in _SERVER_BANNERS
    return True


def emit_implied(evidence):
    """Emit one indirect observation per technology in each service."""
    scopes = defaultdict(list)
    for row in evidence.items:
        service = row.service_id or (row.port, row.protocol)
        scopes[row.asset_id, service].append(row)

    rules = {_name_key(parent): children for parent, children in IMPLICATIONS.items()}
    scores = {'likely': 1, 'certain': 2}
    for rows in scopes.values():
        known = {_name_key(row.name) for row in rows}
        roots = [row for row in rows if _name_key(row.name) in rules and row.confidence in scores
                 and not row.source.startswith(_PACKAGE_SOURCES)]
        roots.sort(key=lambda row: (scores[row.confidence], bool(row.version)), reverse=True)
        for row in roots:
            parent = _name_key(row.name)
            pending = deque([parent])
            visited = {parent}
            while pending:
                parent = pending.popleft()
                for child in rules.get(parent, ()):
                    key = _name_key(child)
                    if key in visited or not _allows_implication(parent, child, row.source):
                        continue
                    visited.add(key)
                    pending.append(key)
                    if key in known:
                        continue
                    known.add(key)
                    evidence.add(replace(row, name=canonical_name(child)[:160], version=None, confidence='unsure',
                                         category=category(child, 'other'), source=IMPLIED_SOURCE))
