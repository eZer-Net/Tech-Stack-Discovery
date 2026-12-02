"""Run applicable analyzers against immutable collected artifacts."""
from techfingerprint.services.analysis.adapters.offline import OfflineToolAdapter
from techfingerprint.services.analysis.aggregator import canonical_name
from techfingerprint.services.analysis.analyzers import HeaderAnalyzer
from techfingerprint.services.analysis.analyzers.signatures import CookieSignatureAnalyzer
from techfingerprint.services.analysis.evidence import Evidence, EvidenceStore
from techfingerprint.services.analysis.inference import emit_implied
from techfingerprint.services.analysis.registry import AnalyzerRegistry
from techfingerprint.services.analysis.web_security import REPORT_NAME, summarize
from techfingerprint.services.scope import ScopeManager
from techfingerprint.shared.urls import is_dependency_content


class TechnologyEngine:

    def __init__(self, store, evidence, policy, runner, logs, tools=None):
        self.store = store
        self.evidence = evidence
        self.registry = AnalyzerRegistry()
        self.policy = policy
        self.runner = runner
        self.logs = logs
        self.tools = tools or {}

    def emit(self, endpoint, name, version, confidence, source, category_name, artifact=None):
        name = canonical_name(name)
        name = self.registry.aliases.get(name.casefold(), name)[:160]
        if not name:
            return
        self.evidence.add(Evidence(endpoint.asset.id, endpoint.asset.type, endpoint.asset.value, endpoint.port, endpoint.protocol, name, str(version) if version else None, confidence, category_name, source, artifact, endpoint.key))

    def analyze(self):
        self.registry.prepare(self.store)
        for a in self.store.items:
            if a.role == 'dependency':
                if a.complete and is_dependency_content(a.url, a.mime):
                    def emit_dependency(n, v, c, s, g):
                        self.emit(a.endpoint, n, v, c, 'Linked dependency: ' + s, g, a.id)
                    for supports, analyze in self.registry.linked:
                        if supports(a):
                            analyze(a, emit_dependency)
                continue
            for analyzer in self.registry.generic:
                if isinstance(analyzer, HeaderAnalyzer) and a.source in ('http', 'tls') and not ScopeManager(a.endpoint).allows(a.url):
                    continue  # external dependency headers describe its origin, not the parent server
                if analyzer.supports(a):
                    analyzer.analyze(a, lambda n, v, c, s, g: self.emit(a.endpoint, n, v, c, s, g, a.id))
        # Declared forms carry framework hints in CSRF field names.
        for row in getattr(self.store, 'forms', []):
            for name, cat, field in CookieSignatureAnalyzer.csrf_evidence(row.get('fieldNames', [])):
                self.evidence.add(Evidence(row['assetId'], row['assetType'], row['assetValue'], row['port'], row['protocol'], name, None, 'likely', cat, f'CSRF form field: {field} [{row["sourceArtifact"]}]', row['sourceArtifact'], row['serviceId']))
        groups = {}
        for a in self.store.items:
            groups.setdefault(a.endpoint.key, []).append(a)
        for key, items in groups.items():
            endpoint = items[0].endpoint
            names = {e.name for e in self.evidence.items if e.service_id == endpoint.key}
            for analyzer in self.registry.specialized(names):
                for a in items:
                    if a.role == 'primary' and analyzer.supports(a):
                        analyzer.analyze(a, lambda n, v, c, s, g: self.emit(a.endpoint, n, v, c, s, g, a.id))
            observations = [a.security for a in items if a.source == 'http' and a.role == 'primary']
            captured = [a.security for a in items if a.source == 'har' and a.security.get('assessment') == 'observed']
            summary = summarize(observations)
            if captured:
                summary = 'Offline HAR: captured header presence only; missing headers and cookies may have been sanitized. ' + '; '.join((f"{name}: {sum((o['headers'].get(name) is True for o in captured))}/{len(captured)} captured responses" for name in captured[0]['headers']))
            if summary:
                self.emit(endpoint, REPORT_NAME, None, 'certain', summary, 'web_security')
            if self.policy.offline_tools:
                OfflineToolAdapter(self.policy, self.runner, self.logs, self.tools).analyze(endpoint, items, self.emit)
        emit_implied(self.evidence)

