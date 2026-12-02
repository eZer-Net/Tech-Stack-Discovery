"""UI display-error diagnostics: contained, observable, never recursive.

Regression target: presenters used bare ``except Exception: pass`` — a
display failure vanished without a trace. The sink keeps the containment
(no raise out of the presenter) while making the failure observable in a
JSONL journal row.
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from techfingerprint.ui import diagnostics
from techfingerprint.ui.presenter import present_page_processed, present_report_categories
from techfingerprint.shared.events import PageProcessed, ReportCategories


class DiagnosticsSink(unittest.TestCase):

    def setUp(self):
        self._old = diagnostics._sink_path
        diagnostics._sink_path = None

    def tearDown(self):
        diagnostics._sink_path = self._old

    def test_silent_by_default(self):
        """Without configure_sink the note is a no-op that never raises."""
        diagnostics.note_display_error('page-processed', RuntimeError('boom'))

    def test_row_written_to_sink(self):
        with tempfile.TemporaryDirectory(prefix='ui-diag-') as tmp:
            sink = Path(tmp) / 'ui-display-errors.jsonl'
            diagnostics.configure_sink(sink)
            diagnostics.note_display_error('page-processed', RuntimeError('boom'))
            rows = [json.loads(line) for line in sink.read_text().splitlines()]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['event'], 'ui-display-error')
        self.assertEqual(rows[0]['context'], 'page-processed')
        self.assertIn('RuntimeError: boom', rows[0]['error'])

    def test_failing_sink_never_raises(self):
        with tempfile.TemporaryDirectory(prefix='ui-diag-') as tmp:
            diagnostics.configure_sink(Path(tmp) / 'missing-dir' / 'sink.jsonl')
            diagnostics.note_display_error('page-processed', RuntimeError('boom'))

    def test_presenters_route_failures_to_sink(self):
        with tempfile.TemporaryDirectory(prefix='ui-diag-') as tmp:
            sink = Path(tmp) / 'ui-display-errors.jsonl'
            diagnostics.configure_sink(sink)
            page = PageProcessed('https://site.test/a', 1, 200, 0, 0, None, expanded=False, page=True, max_depth=3, redirect_target=None, redirect_action=None)
            with patch('techfingerprint.ui.presenter.print_resource', side_effect=TypeError('render blew up')):
                present_page_processed(page)
            report = ReportCategories('https://site.test/', {'cms': ['WordPress']})
            with patch('techfingerprint.ui.presenter.print_block', side_effect=TypeError('render blew up')):
                present_report_categories(report)
            rows = [json.loads(line) for line in sink.read_text().splitlines()]
        self.assertEqual([r['context'] for r in rows], ['page-processed', 'report-categories'])
        self.assertTrue(all('TypeError: render blew up' in r['error'] for r in rows))
