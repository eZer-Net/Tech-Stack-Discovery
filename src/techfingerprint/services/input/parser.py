from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

from techfingerprint.shared.models import AssetRecord, AssetReport, PortRecord
from techfingerprint.infrastructure.filesystem.io import read_json

_HOST_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?!-)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\.?$"
)


def load_raw_report(path: Path) -> object:
    return read_json(path)


def parse_manual_assets(values: list[str]) -> AssetReport:
    assets: list[AssetRecord] = []
    seen: set[tuple[str, str]] = set()

    for raw_value in values:
        raw_value = raw_value.strip()
        if not raw_value:
            continue
        explicit_type, value = _split_type_prefix(raw_value)
        port = None
        if explicit_type in (None, 'ip'):
            try:
                ipaddress.ip_address(value)
            except ValueError:
                match = re.fullmatch(r'(\[[^]]+\]|[^:]+):(\d+)', value)
                if match:
                    try: host = str(ipaddress.ip_address(match[1].strip('[]')))
                    except ValueError: pass
                    else:
                        port = int(match[2]); value = host
                        if not 1<=port<=65535: raise ValueError('Invalid explicit port')
        asset_type = explicit_type or infer_asset_type(value)
        normalized = value.strip()
        key = (asset_type, normalized.lower())
        if key in seen:
            if port is not None:
                asset = next(a for a in assets if (a.type,a.value.lower())==key)
                if not any(p.port==port for p in asset.ports): asset.ports.append(PortRecord(port))
            continue
        seen.add(key)
        assets.append(AssetRecord(id=len(assets) + 1, value=normalized, type=asset_type, ports=[PortRecord(port)] if port is not None else []))

    return AssetReport(assets=assets)


def _split_type_prefix(value: str) -> tuple[str | None, str]:
    prefixes = {"ip", "domain", "subdomain", "url"}
    if ":" not in value:
        return None, value
    prefix, remainder = value.split(":", 1)
    if prefix.lower() in prefixes:
        return prefix.lower(), remainder.strip()
    return None, value


def infer_asset_type(value: str) -> str:
    candidate = value.strip()
    if candidate.startswith(("http://", "https://", "ws://", "wss://")):
        parsed = urlsplit(candidate)
        if not parsed.hostname:
            raise ValueError(f"Invalid URL: {value}")
        return "url"
    try:
        ipaddress.ip_address(candidate)
        return "ip"
    except ValueError:
        pass
    hostname = candidate.rstrip(".")
    if not _HOST_RE.fullmatch(hostname):
        raise ValueError(
            f"Could not determine asset type '{value}'. "
            "Use a domain:, subdomain:, url: or ip: prefix."
        )
    # Heuristic without Public Suffix List: two labels mean domain, more mean subdomain.
    return "domain" if hostname.count(".") == 1 else "subdomain"
