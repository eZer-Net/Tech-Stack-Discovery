"""Typed in-process events exchanged between services and the UI.

Events are plain frozen dataclasses passed as synchronous callback
arguments — no bus, no queue, no cross-process transport. Field order
mirrors the legacy view signatures so the presenter renders byte-identical
output.
"""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class PageProcessed:
    """One processed fetch, as the collection view renders it.

    ``url`` is the stored artifact URL, ``references`` the per-reference
    (label, url, decision, depth) rows queued for display, ``note`` the
    diagnostic line and ``page``/``expanded`` the display decisions the
    engine made for this fetch.
    """
    url: str
    depth: int
    status: int | None
    artifacts: list = field(default_factory=list)
    references: list = field(default_factory=list)
    note: str | None = None
    expanded: bool = True
    page: bool = True
    max_depth: int | None = None
    redirect_target: str | None = None
    redirect_action: str | None = None


@dataclass(frozen=True)
class ReportCategories:
    """Per-asset technology category summary of the generated report."""
    asset: str
    categories: dict = field(default_factory=dict)
