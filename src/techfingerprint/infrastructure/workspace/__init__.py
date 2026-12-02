"""Workspace lifecycle: Results/<scan-id>/ layout creation and initialization."""

import re
from datetime import datetime, timezone
from pathlib import Path

from techfingerprint.shared.models import AssetReport, WorkspacePaths
from techfingerprint.infrastructure.filesystem.io import touch, write_json

_LOG_FILES = ("pipeline-events.jsonl", "commands.jsonl", "errors.jsonl", "analyzer-events.jsonl")
_RAW_TECH_FILES = ()
_ARTIFACT_DIRS = ("http", "html", "javascript", "css", "json", "xml", "manifests", "source-maps", "extracted-sources", "websocket", "tls", "network", "other")


def create_workspace(base_dir: Path, report: AssetReport) -> WorkspacePaths:
    base_dir.mkdir(parents=True, exist_ok=True)
    scan_id = _build_scan_id(report)
    root = base_dir / scan_id
    suffix = 2
    while root.exists():
        root = base_dir / f"{scan_id}-{suffix}"
        suffix += 1

    logs = root / "logs"
    asset_logs = logs / "assets"
    artifacts = logs / "artifacts"
    raw = logs / "detections"
    root.mkdir(mode=0o700)
    for directory in (logs, asset_logs, artifacts, raw):
        directory.mkdir(parents=True, exist_ok=True)
    for name in _ARTIFACT_DIRS:
        (artifacts / name).mkdir(parents=True, exist_ok=True)
    for directory in (logs / "evidence", logs / "scanners"):
        directory.mkdir(exist_ok=True)
    for name in _LOG_FILES:
        touch(logs / name)
    for name in _RAW_TECH_FILES:
        touch(raw / name)

    final_report = root / "technologies.json"
    write_json(final_report, {"technologies": []})
    return WorkspacePaths(
        root=root,
        logs=logs,
        asset_logs=asset_logs,
        artifacts=artifacts,
        technologies_raw=raw,
        final_report=final_report,
    )


def initialize_workspace(
    paths: WorkspacePaths,
    *,
    raw_input: object,
    normalized_report: AssetReport,
    source: str,
) -> None:
    write_json(paths.logs / "input.json", raw_input)
    write_json(paths.logs / "normalized-assets.json", normalized_report.to_dict())
    write_json(
        paths.logs / "run.json",
        {
            "scanId": paths.root.name,
            "createdAt": datetime.now(timezone.utc).isoformat(),
            "stage": 2,
            "source": source,
            "status": "initialized",
            "assetsCount": len(normalized_report.assets),
            "relationsCount": len(normalized_report.relations),
            "portBindingsCount": len(normalized_report.port_bindings),
            "toolInventory": "logs/tools.json",
            "eventLog": "logs/pipeline-events.jsonl",
            "finalReport": "technologies.json",
        },
    )


def asset_slug(asset_id: int, value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", value).strip("-._").lower()[:100] or "asset"
    return f"{asset_id:04d}-{slug}"


def _build_scan_id(report: AssetReport) -> str:
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    preferred = next((asset.value for asset in report.assets if asset.type in {"domain", "subdomain"}), None)
    if preferred is None:
        preferred = next((asset.value for asset in report.assets if asset.type == "url"), None)
    if preferred is None:
        preferred = "assets"
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", preferred).strip("-._").lower()[:80] or "assets"
    return f"scan-{timestamp}_{slug}"
