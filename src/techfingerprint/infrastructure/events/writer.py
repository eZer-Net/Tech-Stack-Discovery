"""Structured event journals of the pipeline.

Every stage writes append-only JSONL rows. The writer owns the journal
names and the row shapes (including the UTC timestamp of pipeline rows);
callers pass their payload and never build file paths.

Logging-category ownership — this writer owns:
- Operational Events (application execution): ``pipeline-events.jsonl``
  (``pipeline``), ``scope.jsonl`` (``scope``), ``analyzer-events.jsonl``
  (``analyzer``).
- Technical network records: ``artifacts/network/services.jsonl``
  (``service``) and ``artifacts/captured-requests.jsonl`` (``captured``).
Other Technical Logs belong to their producers (HTTP exchanges to the
transport, ``commands.jsonl`` to the runner, UI display errors to
``ui/diagnostics.py``); Domain Records (inventory, references, forms,
evidence) belong to the artifact and evidence stores.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from techfingerprint.infrastructure.filesystem.jsonl import append_jsonl


class EventWriter:
    """Append rows to the pipeline-level journals under a logs directory."""

    def __init__(self, logs_dir: Path) -> None:
        self.logs_dir = Path(logs_dir)

    def pipeline(self, stage: str, **data) -> None:
        append_jsonl(self.logs_dir / 'pipeline-events.jsonl',
                     {'timestamp': datetime.now(timezone.utc).isoformat(), 'stage': stage, **data})

    def scope(self, row: dict) -> None:
        append_jsonl(self.logs_dir / 'scope.jsonl', row)

    def error(self, row: dict) -> None:
        append_jsonl(self.logs_dir / 'errors.jsonl', row)

    def analyzer(self, row: dict) -> None:
        append_jsonl(self.logs_dir / 'analyzer-events.jsonl', row)

    def service(self, row: dict) -> None:
        """Network service observation rows under the artifacts directory."""
        append_jsonl(self.logs_dir / 'artifacts' / 'network' / 'services.jsonl', row)

    def captured(self, row: dict) -> None:
        """Offline HAR captured-request rows under the artifacts directory."""
        append_jsonl(self.logs_dir / 'artifacts' / 'captured-requests.jsonl', row)
