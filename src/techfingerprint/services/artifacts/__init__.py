"""Artifact service: content-addressed storage and offline path catalogs.

Public API:
- ``ArtifactStore(root, security_observer=None)`` — save artifacts and
  reference decisions; journals ``inventory.jsonl`` / ``references.jsonl``
  / ``forms.jsonl`` (domain records).
- ``SourceMapExtractor().extract(artifact, store, policy, remaining) ->
  (bytes_used, extracted)``
- ``load_catalog(path) -> set[str]`` / ``write_catalog_comparison(path,
  catalog, observations) -> int`` — offline HAR path-catalog comparison.

Inputs are collected responses and policies; outputs are stored files
plus append-only journal rows. ``security_observer`` receives saved
responses (dependency inversion: the store never imports analysis).
"""
from techfingerprint.services.artifacts.path_catalog import load_catalog, write_catalog_comparison
from techfingerprint.services.artifacts.source_maps import SourceMapExtractor
from techfingerprint.services.artifacts.store import ArtifactStore

__all__ = ['ArtifactStore', 'SourceMapExtractor', 'load_catalog', 'write_catalog_comparison']
