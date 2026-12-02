"""Input service: Recon JSON / manual assets → normalized AssetReport.

Public API (all pure functions over plain data):
- ``load_raw_report(path) -> object`` — read a Recon JSON file.
- ``parse_manual_assets(values) -> AssetReport`` — build a report from
  ``--asset`` strings (IP, host, URL).
- ``validate_report(raw) -> (AssetReport | None, list[ValidationIssue])``
  — contract validation of raw input.
- ``normalize_report(report) -> AssetReport`` — deterministic
  normalization (sorting, dedup, port bindings).

Inputs are raw JSON objects / CLI strings; outputs are ``AssetReport``
records from ``techfingerprint.shared.models``. No I/O beyond reading the
given file.
"""
from techfingerprint.services.input.normalizer import normalize_report
from techfingerprint.services.input.parser import load_raw_report, parse_manual_assets
from techfingerprint.services.input.validator import validate_report

__all__ = ['load_raw_report', 'parse_manual_assets', 'validate_report', 'normalize_report']
