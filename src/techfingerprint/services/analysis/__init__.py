"""Analysis service: evidence collection, technology detection, aggregation.

Public API:
- ``TechnologyEngine(store, evidence, policy, runner, logs, tools)`` —
  local analyzers over stored artifacts; ``analyze()`` runs detection and
  ``emit(endpoint, name, version, confidence, source, category, artifact)``
  records evidence.
- ``EvidenceStore(path)`` — append-only evidence journal (domain records).
- ``Evidence`` — one technology observation record.
- ``prepare_results(evidence, store=None) -> AnalysisResult`` — merge
  evidence into the prepared Dashboard shape (technologies with versions,
  confidence and sources/notes, plus per-asset category summary).
- ``category(name, default='other')`` — technology classification.
- ``observe(record, asset_value, invalid_response=False)`` — web-security
  observation for a saved response (injected into ``ArtifactStore``).
- ``match_header_signatures(headers)`` — safe evidence projection from response headers.
- ``AnalyzerRegistry()`` — local analyzer registry (``register`` extends
  the generic analyzer list).
- ``OfflineToolAdapter(policy, runner, logs, tools)`` — external scanner
  jobs (``register`` extends the tool adapter list; adapters implement
  the name/eligible/prepare_args/parse contract).

Inputs are stored artifacts and evidence; outputs are technology records
with versions, confidence and human-readable sources.
"""
from techfingerprint.services.analysis.adapters.offline import OfflineToolAdapter
from techfingerprint.services.analysis.aggregator import (
    AnalysisResult,
    EvidenceAggregator,
    canonical_name,
    prepare_results,
)
from techfingerprint.services.analysis.analyzers import category
from techfingerprint.services.analysis.analyzers.header_signatures import match_header_signatures
from techfingerprint.services.analysis.engine import Evidence, EvidenceStore, TechnologyEngine
from techfingerprint.services.analysis.registry import AnalyzerRegistry
from techfingerprint.services.analysis.web_security import observe

__all__ = ['TechnologyEngine', 'EvidenceStore', 'Evidence', 'EvidenceAggregator',
           'AnalysisResult', 'prepare_results', 'canonical_name', 'category',
           'observe', 'match_header_signatures', 'AnalyzerRegistry', 'OfflineToolAdapter']
