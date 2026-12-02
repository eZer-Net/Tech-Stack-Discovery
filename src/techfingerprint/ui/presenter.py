"""Presenter: the only bridge from structured service events to the console.

Services emit typed events (``techfingerprint.shared.events``); the
presenter renders them through the UI package. Rendering errors are
contained here — a display failure must never change pipeline results,
which is why every renderer call is wrapped.
"""
from techfingerprint.ui.diagnostics import note_display_error
from techfingerprint.ui.views.collection import print_resource
from techfingerprint.ui.components.block import print_block


def present_page_processed(event):
    """Render one collection navigation step."""
    try:
        print_resource(event.url, event.depth, event.status, event.artifacts, event.references, event.note,
                       expanded=event.expanded, page=event.page, max_depth=event.max_depth,
                       redirect_target=event.redirect_target, redirect_action=event.redirect_action)
    except Exception as exc:
        note_display_error('page-processed', exc)  # display must never break collection


def present_report_categories(event):
    """Render one asset's technology category summary block."""
    try:
        print_block(event.asset, [f"{k}: {', '.join(v)}" for k, v in event.categories.items()])
    except Exception as exc:
        note_display_error('report-categories', exc)  # display must never break reporting
