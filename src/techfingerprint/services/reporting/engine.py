"""Reporting: validation, serialization and export of the prepared results.

Reporting owns the Dashboard JSON contract only: it validates the export,
writes ``technologies.json`` and emits per-asset category events through
the typed ``on_categories`` callback (wiring decides how they reach the
screen). Aggregation itself lives in the Analysis service
(``AnalysisResult`` is the hand-off contract).
"""
from techfingerprint.services.reporting.final_report import validate_technology_report
from techfingerprint.infrastructure.filesystem.io import write_json
from techfingerprint.shared.events import ReportCategories


class ReportEngine:

    def __init__(self, workspace, result, on_categories=None):
        self.workspace = workspace
        self.result = result
        self.on_categories = on_categories

    def write(self):
        report = {'technologies': self.result.technologies}
        errors = validate_technology_report(report)
        if errors:
            write_json(self.workspace.logs / 'unexported-technologies.json', report)
            self.workspace.final_report.unlink(missing_ok=True)
            raise ValueError('; '.join(errors))
        write_json(self.workspace.final_report, report)
        for asset, categories in self.result.categories.items():
            if self.on_categories is not None:
                self.on_categories(ReportCategories(asset, categories))
        return len(self.result.technologies)
