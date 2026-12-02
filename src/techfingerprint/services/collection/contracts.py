"""Typed results and the shared state contract of the collection service.

``CollectionResult`` replaces the legacy string-substring contract: the
orchestrator asks ``stop_requested`` instead of scanning diagnostic messages
for ``'HTTP 429'``. The reason strings themselves are unchanged — they remain
the run.json contract.

``CollectionState`` is the single owner of the mutable per-endpoint
collection memory. The engine creates it; the URL router and the form
handler receive it at construction and mutate only through its documented
fields. Nothing else shares these structures.
"""
from collections import Counter
from dataclasses import dataclass, field


@dataclass(slots=True)
class CollectionResult:
    reasons: list[str] = field(default_factory=list)
    stop_requested: bool = False


@dataclass(slots=True)
class CollectionState:
    """Mutable collection memory owned by ``CollectionEngine``.

    ``seen`` — normalized URLs already enqueued or attempted (dedup;
    the routing decision consults it, the walk marks it).
    ``successful`` — URLs whose body survived the soft-404 check; form
    submissions and probes compare against it.
    ``stats`` — per-endpoint discovery statistics (probe hits/misses,
    forms, robots/sitemap paths, redirect-only endpoints). Keys double as
    the console/run.json field names — do not rename.
    ``cookie_retried`` — URLs already re-requested once after a
    Set-Cookie response (single-retry discipline).
    ``attempted_states`` — url -> outgoing Cookie states already tried
    (request-state memory, never persisted).
    """
    seen: set[str] = field(default_factory=set)
    successful: set[str] = field(default_factory=set)
    stats: Counter = field(default_factory=Counter)
    cookie_retried: set[str] = field(default_factory=set)
    attempted_states: dict = field(default_factory=dict)
