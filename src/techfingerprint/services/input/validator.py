from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from techfingerprint.shared.models import (
    AssetRecord,
    AssetReport,
    PortBindingRecord,
    PortRecord,
    RelationRecord,
    ValidationIssue,
)

_HOST_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?!-)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\.?$"
)
_VALID_ASSET_TYPES = {"ip", "domain", "subdomain", "url"}
_VALID_PROTOCOLS = {"tcp", "udp"}
_VALID_STATES = {"open", "closed", "filtered", "unknown"}
_VALID_BINDING_SOURCES = {"MANUAL", "URL_INFERRED", "MIGRATED"}


def validate_report(raw: object) -> tuple[AssetReport | None, list[ValidationIssue]]:
    issues: list[ValidationIssue] = []
    if not isinstance(raw, dict):
        return None, [ValidationIssue("$", "JSON root must be an object.")]

    raw_assets = raw.get("assets")
    if not isinstance(raw_assets, list):
        return None, [ValidationIssue("$.assets", "assets is required and must be an array.")]

    assets: list[AssetRecord] = []
    ids: set[int] = set()
    asset_by_id: dict[int, AssetRecord] = {}

    for index, item in enumerate(raw_assets):
        path = f"$.assets[{index}]"
        if not isinstance(item, dict):
            issues.append(ValidationIssue(path, "Asset entry must be an object."))
            continue

        asset_id = item.get("id")
        if not isinstance(asset_id, int) or isinstance(asset_id, bool) or asset_id <= 0:
            issues.append(ValidationIssue(f"{path}.id", "id must be a positive integer."))
            continue
        if asset_id in ids:
            issues.append(ValidationIssue(f"{path}.id", f"Duplicate id {asset_id}."))
            continue
        ids.add(asset_id)

        asset_type = item.get("type")
        if asset_type not in _VALID_ASSET_TYPES:
            issues.append(ValidationIssue(f"{path}.type", "Allowed types: ip, domain, subdomain or url."))
            continue

        value = item.get("value")
        if not isinstance(value, str) or not value.strip():
            issues.append(ValidationIssue(f"{path}.value", "value must be a non-empty string."))
            continue
        value = value.strip()
        _validate_asset_value(asset_type, value, f"{path}.value", issues)

        notes = item.get("notes")
        if notes is not None and not isinstance(notes, str):
            issues.append(ValidationIssue(f"{path}.notes", "notes must be a string.", "warning"))
            notes = str(notes)

        status_code = item.get("statusCode")
        if status_code is not None:
            if not isinstance(status_code, int) or isinstance(status_code, bool) or not 100 <= status_code <= 599:
                issues.append(ValidationIssue(f"{path}.statusCode", "HTTP status must be an integer from 100 to 599."))
                status_code = None

        ports: list[PortRecord] = []
        raw_ports = item.get("ports", [])
        if raw_ports is None:
            raw_ports = []
        if not isinstance(raw_ports, list):
            issues.append(ValidationIssue(f"{path}.ports", "ports must be an array."))
            raw_ports = []
        if raw_ports and asset_type != "ip":
            issues.append(ValidationIssue(f"{path}.ports", "Ports are expected on IP assets only.", "warning"))

        seen_ports: set[tuple[int, str]] = set()
        for port_index, raw_port in enumerate(raw_ports):
            port_path = f"{path}.ports[{port_index}]"
            port = _validate_port(raw_port, port_path, issues)
            if port is None:
                continue
            port_key = (port.port, port.protocol)
            if port_key in seen_ports:
                issues.append(ValidationIssue(port_path, f"Duplicate port {port.port}/{port.protocol}.", "warning"))
            seen_ports.add(port_key)
            ports.append(port)

        asset = AssetRecord(
            id=asset_id,
            value=value,
            type=asset_type,
            notes=notes,
            status_code=status_code,
            ports=ports,
            tags=item.get("tags") if isinstance(item.get("tags"), list) else None,
            source=item.get("source") if isinstance(item.get("source"), str) else None,
        )
        assets.append(asset)
        asset_by_id[asset_id] = asset

    relations = _validate_relations(raw.get("relations", []), asset_by_id, issues)
    bindings = _validate_bindings(raw.get("portBindings", []), asset_by_id, issues)

    unresolved_ports = raw.get("unresolvedPorts", raw.get("legacyAssetPorts", []))
    if not isinstance(unresolved_ports, list):
        issues.append(ValidationIssue("$.unresolvedPorts", "Expected an array."))
        unresolved_ports = []
    for index, item in enumerate(unresolved_ports):
        path = f"$.unresolvedPorts[{index}]"
        if not isinstance(item, dict) or type(item.get("assetId")) is not int or item["assetId"] not in asset_by_id:
            issues.append(ValidationIssue(path, "Invalid asset reference."))
            continue
        _validate_port(item, path, issues)

    if not assets:
        issues.append(ValidationIssue("$.assets", "No valid assets found."))

    if any(issue.severity == "error" for issue in issues):
        return None, issues
    return AssetReport(assets=assets, relations=relations, port_bindings=bindings, unresolved_ports=unresolved_ports), issues


def _validate_asset_value(asset_type: str, value: str, path: str, issues: list[ValidationIssue]) -> None:
    if asset_type == "ip":
        try:
            ipaddress.ip_address(value)
        except ValueError:
            issues.append(ValidationIssue(path, f"Invalid IP address: {value}."))
        return

    if asset_type == "url":
        try:
            parsed = urlsplit(value)
            if (parsed.scheme not in {"http", "https", "ws", "wss"} or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.port == 0 or any(ord(c)<32 for c in value)):
                raise ValueError("invalid endpoint")
        except ValueError:
            issues.append(ValidationIssue(path, "URL must use HTTP(S) or WS(S), a valid host/port, and no userinfo."))
        return

    if value.startswith(("http://", "https://")) or "/" in value:
        issues.append(ValidationIssue(path, f"Type {asset_type} requires a hostname without scheme or path."))
        return
    if not _HOST_RE.fullmatch(value.rstrip(".")):
        issues.append(ValidationIssue(path, f"Invalid domain name: {value}."))


def _validate_port(raw: object, path: str, issues: list[ValidationIssue]) -> PortRecord | None:
    if not isinstance(raw, dict):
        issues.append(ValidationIssue(path, "Port entry must be an object."))
        return None
    port_value = raw.get("port")
    if not isinstance(port_value, int) or isinstance(port_value, bool) or not 0 <= port_value <= 65535:
        issues.append(ValidationIssue(f"{path}.port", "port must be an integer from 0 to 65535."))
        return None
    protocol = raw.get("protocol", "tcp")
    if not isinstance(protocol, str) or protocol.lower() not in _VALID_PROTOCOLS:
        issues.append(ValidationIssue(f"{path}.protocol", "Allowed protocols: tcp or udp."))
        protocol = "tcp"
    state = raw.get("state", "open")
    if not isinstance(state, str) or state not in _VALID_STATES:
        issues.append(ValidationIssue(f"{path}.state", "state: open, closed, filtered or unknown."))
        state = "unknown"
    service = raw.get("service")
    version = raw.get("version")
    for field_name, field_value in (("service", service), ("version", version)):
        if field_value is not None and not isinstance(field_value, str):
            issues.append(ValidationIssue(f"{path}.{field_name}", f"{field_name} must be a string.", "warning"))
    return PortRecord(
        port=port_value,
        protocol=protocol.lower(),
        state=state,
        service=service if isinstance(service, str) and service.strip() else None,
        version=version if isinstance(version, str) and version.strip() else None,
        notes=raw.get("notes") if isinstance(raw.get("notes"), str) else None,
    )


def _validate_relations(raw: object, assets: dict[int, AssetRecord], issues: list[ValidationIssue]) -> list[RelationRecord]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        issues.append(ValidationIssue("$.relations", "relations must be an array."))
        return []
    output: list[RelationRecord] = []
    for index, item in enumerate(raw):
        path = f"$.relations[{index}]"
        if not isinstance(item, dict):
            issues.append(ValidationIssue(path, "Relation must be an object."))
            continue
        parent_id = item.get("parentAssetId")
        child_id = item.get("childAssetId")
        relation_type = item.get("relationType")
        is_primary = item.get("isPrimary", False)
        if type(parent_id) is not int or parent_id not in assets:
            issues.append(ValidationIssue(f"{path}.parentAssetId", f"Asset id={parent_id} not found."))
        if type(child_id) is not int or child_id not in assets:
            issues.append(ValidationIssue(f"{path}.childAssetId", f"Asset id={child_id} not found."))
        if relation_type not in ("HOSTS", "HAS_SUBDOMAIN", "HAS_URL"):
            issues.append(ValidationIssue(f"{path}.relationType", "Allowed relations: HOSTS, HAS_SUBDOMAIN, HAS_URL."))
        if not isinstance(is_primary, bool):
            issues.append(ValidationIssue(f"{path}.isPrimary", "isPrimary must be boolean.", "warning"))
            is_primary = bool(is_primary)
        if type(parent_id) is int and type(child_id) is int and parent_id in assets and child_id in assets and relation_type in ("HOSTS", "HAS_SUBDOMAIN", "HAS_URL"):
            output.append(RelationRecord(parent_id, child_id, relation_type, is_primary))
    return output


def _validate_bindings(raw: object, assets: dict[int, AssetRecord], issues: list[ValidationIssue]) -> list[PortBindingRecord]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        issues.append(ValidationIssue("$.portBindings", "portBindings must be an array."))
        return []
    output: list[PortBindingRecord] = []
    for index, item in enumerate(raw):
        path = f"$.portBindings[{index}]"
        if not isinstance(item, dict):
            issues.append(ValidationIssue(path, "Port binding must be an object."))
            continue
        asset_id = item.get("assetId")
        ip_asset_id = item.get("ipAssetId")
        port = item.get("port")
        protocol = item.get("protocol", "tcp")
        source = item.get("bindingSource", "MANUAL")
        valid = True
        if type(asset_id) is not int or asset_id not in assets:
            issues.append(ValidationIssue(f"{path}.assetId", f"Asset id={asset_id} not found."))
            valid = False
        if type(ip_asset_id) is not int or ip_asset_id not in assets:
            issues.append(ValidationIssue(f"{path}.ipAssetId", f"IP asset id={ip_asset_id} not found."))
            valid = False
        elif assets[ip_asset_id].type != "ip":
            issues.append(ValidationIssue(f"{path}.ipAssetId", "ipAssetId must reference an IP asset."))
            valid = False
        if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
            issues.append(ValidationIssue(f"{path}.port", "port must be an integer from 0 to 65535."))
            valid = False
        if not isinstance(protocol, str) or protocol.lower() not in _VALID_PROTOCOLS:
            issues.append(ValidationIssue(f"{path}.protocol", "Allowed protocols: tcp or udp."))
            valid = False
        if not isinstance(source, str) or source not in _VALID_BINDING_SOURCES:
            issues.append(ValidationIssue(f"{path}.bindingSource", "bindingSource: MANUAL, URL_INFERRED or MIGRATED."))
            valid = False
        if valid:
            ip_asset = assets[ip_asset_id]
            declared_ports = {(p.port, p.protocol) for p in ip_asset.ports}
            if declared_ports and (port, protocol.lower()) not in declared_ports:
                issues.append(
                    ValidationIssue(
                        path,
                        f"Binding references {port}/{protocol}, absent from ports of IP asset id={ip_asset_id}.",
                        "warning",
                    )
                )
            output.append(PortBindingRecord(asset_id, ip_asset_id, port, protocol.lower(), source))
    return output
