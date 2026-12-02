from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

AssetType = Literal["ip", "domain", "subdomain", "url"]
Confidence = Literal["certain", "likely", "unsure"]


@dataclass(slots=True)
class PortRecord:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str | None = None
    version: str | None = None
    notes: str | None = None
    application_protocol: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "port": self.port,
            "protocol": self.protocol,
            "state": self.state,
        }
        if self.service:
            data["service"] = self.service
        if self.version:
            data["version"] = self.version
        if self.notes is not None:
            data["notes"] = self.notes
        return data


@dataclass(slots=True)
class AssetRecord:
    id: int
    value: str
    type: AssetType
    notes: str | None = None
    status_code: int | None = None
    ports: list[PortRecord] = field(default_factory=list)
    tags: list[str] | None = None
    source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": self.id,
            "value": self.value,
            "type": self.type,
        }
        if self.notes:
            data["notes"] = self.notes
        if self.tags is not None:
            data["tags"] = self.tags
        if self.source is not None:
            data["source"] = self.source
        if self.status_code is not None:
            data["statusCode"] = self.status_code
        if self.ports:
            data["ports"] = [port.to_dict() for port in self.ports]
        return data


@dataclass(slots=True)
class RelationRecord:
    parent_asset_id: int
    child_asset_id: int
    relation_type: str
    is_primary: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "parentAssetId": self.parent_asset_id,
            "childAssetId": self.child_asset_id,
            "relationType": self.relation_type,
            "isPrimary": self.is_primary,
        }


@dataclass(slots=True)
class PortBindingRecord:
    asset_id: int
    ip_asset_id: int
    port: int
    protocol: str = "tcp"
    binding_source: str = "MANUAL"

    def to_dict(self) -> dict[str, Any]:
        return {
            "assetId": self.asset_id,
            "ipAssetId": self.ip_asset_id,
            "port": self.port,
            "protocol": self.protocol,
            "bindingSource": self.binding_source,
        }


@dataclass(slots=True)
class AssetReport:
    assets: list[AssetRecord]
    relations: list[RelationRecord] = field(default_factory=list)
    port_bindings: list[PortBindingRecord] = field(default_factory=list)
    unresolved_ports: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "assets": [asset.to_dict() for asset in self.assets],
            "relations": [relation.to_dict() for relation in self.relations],
            "portBindings": [binding.to_dict() for binding in self.port_bindings],
            "unresolvedPorts": self.unresolved_ports,
        }


@dataclass(slots=True)
class ValidationIssue:
    path: str
    message: str
    severity: Literal["error", "warning"] = "error"

    def __str__(self) -> str:
        return f"[{self.severity.upper()}] {self.path}: {self.message}"


@dataclass(slots=True)
class ToolStatus:
    name: str
    command: str
    status: Literal["system", "local", "missing", "failed"]
    path: str | None = None
    version: str | None = None
    message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "command": self.command,
            "status": self.status,
            "path": self.path,
            "version": self.version,
            "message": self.message,
        }


@dataclass(slots=True)
class WorkspacePaths:
    root: Path
    logs: Path
    asset_logs: Path
    artifacts: Path
    technologies_raw: Path
    final_report: Path


@dataclass(frozen=True)
class ServiceEndpoint:
    """One service address of an asset: scheme, host and port resolved to a URL."""
    asset: "AssetRecord"
    url: str
    port: int | None = None
    protocol: str = 'tcp'

    @property
    def key(self):
        from techfingerprint.shared.urls import origin
        return f'{self.asset.id}:{origin(self.url)}'
