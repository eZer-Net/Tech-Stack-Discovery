"""Architecture rules, enforced by AST parsing.

The modular monolith lives or dies by its dependency direction:
``shared`` ← ``infrastructure`` ← ``services`` ← ``app``/``ui``. These
tests parse every source file and fail on any import that crosses the
matrix below, so a boundary violation is a red test, not a code-review
note. Root-level compatibility shims are exempt (they exist only to
re-export canonical paths).

The checkers are pure functions over source text so the negative tests at
the bottom can prove the rules actually detect violations.
"""
import ast
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / 'src' / 'techfingerprint'

# Allowed techfingerprint areas per area. An importer may always import
# its own area. Root-level modules (shims) are exempt.
MATRIX = {
    'shared': {'shared'},
    'infrastructure': {'shared', 'infrastructure'},
    'services': {'shared', 'infrastructure', 'services'},
    'ui': {'shared', 'ui'},
    'app': {'shared', 'infrastructure', 'services', 'ui', 'app'},
}
# Legacy locations that must never be imported anywhere (their content
# moved; only the shim files themselves may name them).
LEGACY_PREFIXES = (
    'techfingerprint.core',
    'techfingerprint.collection.',
    'techfingerprint.analysis.',
    'techfingerprint.reporting.',
    'techfingerprint.scope.',
    'techfingerprint.input.',
    'techfingerprint.utils.',
    'techfingerprint.tools.',
)
SHIM_FILES = {
    'models.py', 'errors.py', 'cli.py',
    'pipeline/unified.py', 'artifacts/har.py',
}
# The public API surface every service must keep importable from its
# package root (contract tests below).
SERVICE_PUBLIC_API = {
    'input': ['load_raw_report', 'parse_manual_assets', 'validate_report', 'normalize_report'],
    'scope': ['ScopeManager', 'ServiceRouter'],
    'collection': ['CollectionEngine', 'CollectionResult', 'CollectionState', 'QueueEntry',
                   'Budget', 'InfrastructureCollector', 'DiscoveryEngine'],
    'artifacts': ['ArtifactStore', 'SourceMapExtractor', 'load_catalog', 'write_catalog_comparison'],
    'analysis': ['TechnologyEngine', 'EvidenceStore', 'Evidence', 'EvidenceAggregator',
                 'canonical_name', 'category', 'observe', 'match_header_signatures', 'AnalyzerRegistry',
                 'OfflineToolAdapter'],
    'reporting': ['ReportEngine'],
}


def area_of(relative: Path) -> str | None:
    parts = relative.parts
    if len(parts) < 2:
        return None  # root-level shim
    area = parts[0]
    return area if area in MATRIX else None  # root shim packages (pipeline/, artifacts/)


def imported_modules(tree) -> list[tuple[str, int]]:
    """(module, level) pairs; level > 0 marks a relative import."""
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            module = node.module or ''
            if node.level > 0 or module.startswith('techfingerprint'):
                found.append((module, node.level))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith('techfingerprint') and alias.name != 'techfingerprint':
                    found.append((alias.name, 0))
    return found


def dependency_violations(source: str, module_name: str, area: str) -> list[str]:
    """Cross-area imports outside the matrix, resolved against ``module_name``."""
    tree = ast.parse(source)
    violations = []
    for module, _level in imported_modules(tree):
        if module == 'techfingerprint':
            continue  # bare package root (version lookup) is neutral
        target = module.split('.')[1] if module.count('.') >= 1 else module
        if target not in (MATRIX[area] | {area}):
            violations.append(f'{module} (area {area})')
    return violations


def internal_cross_service_violations(source: str, module_name: str, area: str) -> list[str]:
    """Service-to-service imports must use the other service's public root.

    ``from techfingerprint.services.scope import ServiceRouter`` is fine;
    ``from techfingerprint.services.scope.policy import ScopeManager``
    reaches into a neighbor's internals and is a violation.
    """
    if area != 'services':
        return []
    violations = []
    for module, _level in imported_modules(ast.parse(source)):
        parts = module.split('.')
        if len(parts) >= 4 and parts[:2] == ['techfingerprint', 'services']:
            neighbor = parts[2]
            own_parts = module_name.split('.')
            own = own_parts[2] if len(own_parts) > 3 else None
            if neighbor != own:
                violations.append(f'{module} (use techfingerprint.services.{neighbor})')
    return violations


def relative_import_violations(source: str, module_name: str, area: str) -> list[str]:
    """Relative imports may not cross an area boundary.

    A relative import of level N from ``module_name`` resolves against the
    importer's package walked up N parents. If the resolved top-level
    module is not the package root itself and its area differs from the
    importer's area, the import crosses a boundary.
    """
    tree = ast.parse(source)
    violations = []
    package = module_name.split('.')[:-1] if module_name else []
    for module, level in imported_modules(tree):
        if level == 0:
            continue
        base = package[:len(package) - level] if level <= len(package) else []
        parts = base + (module.split('.') if module else [])
        if not parts:
            continue
        if parts == ['techfingerprint']:
            continue  # bare package root (version lookup) is neutral
        target_top = parts[0]
        resolved_area = parts[1] if len(parts) > 1 and parts[0] == 'techfingerprint' else None
        if resolved_area is None or resolved_area != area:
            violations.append(f'relative import {module!r} (level {level}) crosses into {target_top}')
    return violations


def service_edges(tree, module_name: str) -> set[tuple[str, str]]:
    """Dependency edges between services for cycle detection."""
    edges = set()
    own_parts = module_name.split('.')
    own = own_parts[2] if len(own_parts) > 3 and own_parts[1] == 'services' else None
    if own is None:
        return edges
    for module, _level in imported_modules(tree):
        parts = module.split('.')
        if len(parts) >= 3 and parts[:2] == ['techfingerprint', 'services'] and parts[2] in SERVICE_PUBLIC_API:
            neighbor = parts[2]
            if neighbor != own:
                edges.add((own, neighbor))
    return edges


def find_cycles(edges: set[tuple[str, str]]) -> list[list[str]]:
    """Simple cycle search over the service dependency graph."""
    graph: dict[str, set[str]] = {}
    for a, b in edges:
        graph.setdefault(a, set()).add(b)
    cycles = []

    def walk(node, path, visited_in_path):
        for nxt in sorted(graph.get(node, ())):
            if nxt in visited_in_path:
                cycles.append(path[path.index(nxt):] + [nxt])
            elif nxt not in sum(cycles, []) and len(path) < 16:
                walk(nxt, [*path, nxt], {*visited_in_path, nxt})

    for start in sorted(graph):
        walk(start, [start], {start})
    unique = []
    for cycle in cycles:
        normalized = min(tuple(cycle[i:] + cycle[:i] for i in range(len(cycle) - 1)))
        if list(normalized) not in unique:
            unique.append(list(normalized))
    return unique


def module_name_of(path: Path) -> str:
    rel = path.relative_to(SRC).with_suffix('')
    posix = str(rel)
    if posix in SHIM_FILES or rel.parts[0] not in MATRIX:
        return ''
    return 'techfingerprint.' + posix.replace('/', '.')


class ArchitectureRules(unittest.TestCase):

    def test_dependency_matrix(self):
        violations = []
        for path in sorted(SRC.rglob('*.py')):
            area = area_of(path.relative_to(SRC).with_suffix(''))
            name = module_name_of(path)
            if area is None:
                continue
            source = path.read_text()
            violations += [f'{name}: {v}' for v in dependency_violations(source, name, area)]
            violations += [f'{name}: {v}' for v in internal_cross_service_violations(source, name, area)]
            violations += [f'{name}: {v}' for v in relative_import_violations(source, name, area)]
        self.assertEqual(violations, [])

    def test_no_legacy_import_paths(self):
        violations = []
        for path in sorted(SRC.rglob('*.py')):
            rel = path.relative_to(SRC)
            posix = str(rel.with_suffix(''))
            if posix in SHIM_FILES:
                continue
            for module, _level in imported_modules(ast.parse(path.read_text())):
                if any(module == p.rstrip('.') or module.startswith(p) for p in LEGACY_PREFIXES):
                    violations.append(f'{posix}: legacy import {module}')
        self.assertEqual(violations, [])

    def test_no_cyclic_service_dependencies(self):
        edges = set()
        for path in sorted((SRC / 'services').rglob('*.py')):
            edges |= service_edges(ast.parse(path.read_text()), module_name_of(path))
        self.assertEqual(find_cycles(edges), [], f'service edges: {sorted(edges)}')

    def test_artifact_store_does_not_import_analyzers(self):
        """The store receives response observers via injection."""
        source = (SRC / 'services' / 'artifacts' / 'store.py').read_text()
        self.assertNotIn('techfingerprint.services.analysis', source)

    def test_services_never_import_ui_or_app(self):
        violations = []
        for path in sorted((SRC / 'services').rglob('*.py')):
            for module, _level in imported_modules(ast.parse(path.read_text())):
                if module.split('.')[1] in ('ui', 'app'):
                    violations.append(f'{path.relative_to(SRC)}: {module}')
        self.assertEqual(violations, [])

    def test_service_public_api_contract(self):
        """Every documented public name is importable from the service root."""
        import importlib
        problems = []
        for service, names in SERVICE_PUBLIC_API.items():
            module = importlib.import_module(f'techfingerprint.services.{service}')
            exported = set(getattr(module, '__all__', []))
            for name in names:
                if name not in exported:
                    problems.append(f'{service}: {name} missing from __all__')
                    continue
                if not hasattr(module, name):
                    problems.append(f'{service}: {name} in __all__ but not importable')
        self.assertEqual(problems, [])


class RulesDetectViolations(unittest.TestCase):
    """Negative verification: the checkers catch deliberate violations."""

    def test_matrix_violation_detected(self):
        source = 'from techfingerprint.ui.console import ConsoleBlock\n'
        self.assertEqual(dependency_violations(source, 'techfingerprint.services.x', 'services'),
                         ['techfingerprint.ui.console (area services)'])

    def test_internal_cross_service_violation_detected(self):
        source = 'from techfingerprint.services.scope.policy import ScopeManager\n'
        self.assertEqual(
            internal_cross_service_violations(source, 'techfingerprint.services.collection.engine', 'services'),
            ['techfingerprint.services.scope.policy (use techfingerprint.services.scope)'])

    def test_internal_cross_service_same_package_allowed(self):
        source = 'from techfingerprint.services.collection.routing import UrlRouter\n'
        self.assertEqual(
            internal_cross_service_violations(source, 'techfingerprint.services.collection.engine', 'services'),
            [])

    def test_relative_import_across_areas_detected(self):
        source = 'from ...shared.models import AssetRecord\n'
        self.assertTrue(relative_import_violations(source, 'techfingerprint.services.collection.engine', 'services'))

    def test_relative_import_inside_area_allowed(self):
        source = 'from .routing import UrlRouter\n'
        self.assertEqual(relative_import_violations(source, 'techfingerprint.services.collection.engine', 'services'), [])

    def test_cycle_detected(self):
        edges = {('analysis', 'reporting'), ('reporting', 'analysis')}
        self.assertEqual(len(find_cycles(edges)), 1)

    def test_acyclic_graph_clean(self):
        edges = {('collection', 'scope'), ('analysis', 'scope'), ('reporting', 'analysis')}
        self.assertEqual(find_cycles(edges), [])
