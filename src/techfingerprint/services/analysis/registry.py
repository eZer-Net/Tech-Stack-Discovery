"""The analyzer registry: generic analyzers plus CMS specialization.

``AnalyzerRegistry`` owns the run order of the built-in generic analyzers
and the CMS specializations. New artifact analyzers plug in through
``register`` (implementation of the ``supports``/``analyze`` contract the
built-ins follow) without touching the engine.
"""
from techfingerprint.services.analysis.analyzers import (
    CMS,
    CMSAnalyzer,
    CookieSignatureAnalyzer,
    HeaderAnalyzer,
    PackageAnalyzer,
    StaticAnalyzer,
)

from techfingerprint.services.analysis.analyzers.catalog import CatalogAnalyzer
from techfingerprint.services.analysis.analyzers.markup import MarkupAnalyzer
from techfingerprint.services.analysis.analyzers.protocols import WebSocketProtocolAnalyzer
from techfingerprint.services.analysis.analyzers.structured import StructuredArtifactAnalyzer


class AnalyzerRegistry:

    def __init__(self):
        catalog = CatalogAnalyzer()
        self.generic = [HeaderAnalyzer(catalog.catalog.replaces_recog_banner)]
        self.linked = []
        self._preparations = []
        static = StaticAnalyzer(catalog.catalog.replaces_generator)
        self.register(static, linked=static.analyze_linked)
        self.register(PackageAnalyzer())
        self.register(CookieSignatureAnalyzer())
        structured = StructuredArtifactAnalyzer()
        self.register(structured, prepare=structured.prepare)
        self.register(WebSocketProtocolAnalyzer())
        markup = MarkupAnalyzer()
        self.register(markup, linked=markup.analyze)
        self.aliases = catalog.catalog.aliases
        self.register(catalog, linked=catalog.analyze_linked)

    def register(self, analyzer, *, linked=None, prepare=None) -> None:
        """Register an artifact analyzer and optionally its client-only dependency analysis.

        The analyzer implements supports(artifact) and analyze(artifact, emit).
        A linked handler receives only eligible static dependencies.
        A preparation handler can correlate data in the finished artifact store.
        """
        self.generic.append(analyzer)
        if linked is not None:
            self.linked.append((analyzer.supports, linked))
        if prepare is not None:
            self._preparations.append(prepare)

    def prepare(self, store) -> None:
        for prepare in self._preparations:
            prepare(store)

    def specialized(self, names):
        return [CMSAnalyzer(n) for n in CMS if n in names]
