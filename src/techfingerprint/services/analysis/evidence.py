"""Typed evidence and append-only evidence journal.

Logging category: Domain Records. ``EvidenceStore`` owns
``evidence/evidence.jsonl`` — the technology-observation journal whose rows
feed the report; process narration is owned by the event writer.
"""
from dataclasses import dataclass, asdict
from techfingerprint.infrastructure.filesystem.jsonl import append_jsonl

@dataclass(frozen=True)
class Evidence:
    asset_id: int
    asset_type: str
    asset_value: str
    port: int | None
    protocol: str
    name: str
    version: str | None
    confidence: str
    category: str
    source: str
    artifact_id: str | None = None
    service_id: str | None = None

class EvidenceStore:

    def __init__(self, path):
        self.path = path
        self.items = []

    def add(self, e):
        self.items.append(e)
        append_jsonl(self.path, asdict(e))
