from __future__ import annotations

import json

_ALLOWED_CONFIDENCE = {"certain", "likely", "unsure"}
_ALLOWED_ASSET_TYPES = {"ip", "domain", "subdomain", "url"}


def validate_technology_report(raw: object) -> list[str]:
    if not isinstance(raw, dict) or not isinstance(raw.get("technologies"), list):
        return ["technologies: expected an array in an object"]
    errors: list[str] = []
    technologies = raw["technologies"]
    if len(technologies) > 1000:
        errors.append("technologies: Dashboard limit is 1000 records per import")
    for index, item in enumerate(technologies):
        path = f"technologies[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{path}: expected object")
            continue
        for field, limit in (("name", 160), ("version", 80), ("source", 1000)):
            if field != "name" and field not in item:
                continue
            value = item.get(field)
            if not isinstance(value, str) or len(value.strip()) > limit or (field == "name" and not value.strip()):
                errors.append(f"{path}.{field}: invalid string (max {limit})")
        if "confidence" in item and (not isinstance(item["confidence"], str) or item["confidence"] not in _ALLOWED_CONFIDENCE):
            errors.append(f"{path}.confidence: certain, likely or unsure")
        binding = item.get("bindToAsset")
        if binding is not None:
            if not isinstance(binding, dict):
                errors.append(f"{path}.bindToAsset: expected object or null")
            else:
                if not isinstance(binding.get("type"), str) or binding["type"] not in _ALLOWED_ASSET_TYPES:
                    errors.append(f"{path}.bindToAsset.type: invalid asset type")
                value = binding.get("value")
                if not isinstance(value, str) or not 1 <= len(value.strip()) <= 2048:
                    errors.append(f"{path}.bindToAsset.value: expected 1–2048 characters")
        if "bindToPort" in item:
            port = item["bindToPort"]
            if not isinstance(port, dict) or type(port.get("port")) is not int or not 0 <= port["port"] <= 65535 or port.get("protocol") not in ("tcp", "udp"):
                errors.append(f"{path}.bindToPort: invalid port/protocol")
            if not isinstance(binding, dict) or binding.get("type") != "ip":
                errors.append(f"{path}.bindToPort: requires IP asset binding")
        if "position" in item and (type(item["position"]) is not int or item["position"] < 0):
            errors.append(f"{path}.position: expected nonnegative integer")
    if not errors and len(json.dumps(raw, ensure_ascii=False, indent=2).encode("utf-8")) + 1 > 50 * 1024 * 1024:
        errors.append("Dashboard import limit: 50 MiB")
    return errors
