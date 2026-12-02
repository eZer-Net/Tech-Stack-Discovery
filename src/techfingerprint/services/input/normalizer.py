from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit, urlunsplit

from techfingerprint.shared.models import AssetRecord, AssetReport, PortBindingRecord, PortRecord, RelationRecord


def normalize_report(report: AssetReport) -> AssetReport:
    assets: list[AssetRecord] = []
    for asset in report.assets:
        value = normalize_asset_value(asset.type, asset.value)
        ports = sorted(
            [
                PortRecord(
                    port=port.port,
                    protocol=port.protocol.lower(),
                    state=port.state,
                    service=port.service.strip() if port.service else None,
                    version=port.version.strip() if port.version else None,
                    notes=port.notes,
                )
                for port in asset.ports
            ],
            key=lambda item: (item.port, item.protocol),
        )
        assets.append(
            AssetRecord(
                id=asset.id,
                value=value,
                type=asset.type,
                notes=asset.notes.strip() if asset.notes else None,
                status_code=asset.status_code,
                ports=ports,
                tags=asset.tags,
                source=asset.source,
            )
        )

    return AssetReport(
        assets=sorted(assets, key=lambda item: item.id),
        relations=[RelationRecord(r.parent_asset_id, r.child_asset_id, r.relation_type, r.is_primary) for r in report.relations],
        port_bindings=[PortBindingRecord(b.asset_id, b.ip_asset_id, b.port, b.protocol.lower(), b.binding_source) for b in report.port_bindings],
        unresolved_ports=report.unresolved_ports,
    )


def normalize_asset_value(asset_type: str, value: str) -> str:
    value = value.strip()
    if asset_type == "ip":
        return str(ipaddress.ip_address(value))
    if asset_type in {"domain", "subdomain"}:
        return value.rstrip(".").lower()
    parsed = urlsplit(value)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port
    if (scheme in {"http", "ws"} and port == 80) or (scheme in {"https", "wss"} and port == 443):
        port = None
    netloc = hostname
    if ":" in hostname and not hostname.startswith("["):
        netloc = f"[{hostname}]"
    if port is not None:
        netloc = f"{netloc}:{port}"
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))
