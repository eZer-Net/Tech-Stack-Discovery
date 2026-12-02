"""Collection service: the network research core.

Public API:
- ``CollectionEngine(policy, budget, store, logs, on_page=None).collect(endpoint, point_only=False) -> CollectionResult``
  — breadth-first collection within the endpoint scope. ``on_page``
  receives typed ``PageProcessed`` events (silent default).
- ``CollectionResult(reasons, stop_requested)`` — typed stage outcome;
  ``reasons`` are diagnostic strings, ``stop_requested`` marks politeness
  stops (HTTP 429).
- ``CollectionState()`` — the mutable per-endpoint memory (``seen``,
  ``successful``, ``stats``, ``cookie_retried``, ``attempted_states``),
  owned by the engine and passed to its router/form handler.
- ``Budget(policy, runner)`` — shared per-asset request/byte limits.
- ``InfrastructureCollector(policy, runner, network_log, nmap)`` — port
  and service discovery for manual IP assets.
- ``DiscoveryEngine()`` — static reference extraction from collected
  bodies (also used by offline HAR ingestion).

Internals (transport, queue, routing, discovery details, soft-404,
probe, forms) are not part of the public surface.
"""
from techfingerprint.services.collection.budget import Budget
from techfingerprint.services.collection.contracts import CollectionResult, CollectionState
from techfingerprint.services.collection.discovery import DiscoveryEngine
from techfingerprint.services.collection.engine import CollectionEngine
from techfingerprint.services.collection.infrastructure import InfrastructureCollector
from techfingerprint.services.collection.queue import QueueEntry

__all__ = ['CollectionEngine', 'CollectionResult', 'CollectionState', 'QueueEntry',
           'Budget', 'InfrastructureCollector', 'DiscoveryEngine']
