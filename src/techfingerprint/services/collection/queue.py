"""Priority queue entries for the collection breadth-first walk.

The heap sort key is exactly the legacy tuple: priority, page depth,
artifact depth, insertion order, page flag, URL, parent artifact, kind
metadata, referer. ``order`` is unique, so comparison never reaches the
opaque fields behind it.

Companion contract (see ``routing.UrlRouter.decide``): the walk pairs the
queue with a ``queued`` mapping of each normalized URL to its
``(page depth, artifact depth)`` at enqueue time for dedup and
depth-pair comparison.
"""
from dataclasses import dataclass


@dataclass(order=True, slots=True)
class QueueEntry:
    priority: int
    depth: int
    artifact_depth: int
    order: int
    page: bool
    url: str
    parent: object
    meta: object
    referer: str | None
