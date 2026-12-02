"""Reporting service: validation, serialization and export of the report.

Public API:
- ``ReportEngine(workspace, evidence, store=None, on_categories=None).write() -> int``
  — aggregate prepared analysis results, validate the Dashboard JSON
  contract, write ``technologies.json`` and emit per-asset category
  events. Returns the technology count.

Inputs are evidence/artifact stores (or a prepared ``AnalysisResult``);
outputs are the validated Dashboard JSON file and typed category events.
Console rendering happens only through the ``on_categories`` callback.
"""
from techfingerprint.services.reporting.engine import ReportEngine

__all__ = ['ReportEngine']
