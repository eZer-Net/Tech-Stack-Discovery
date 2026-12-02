"""Summarize already collected HTTP response metadata; never make requests.

Only successful, same-host responses with a usable header map are assessed.
Presence is an observation, not proof of a control's effectiveness.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

REPORT_NAME = "Web security (HTTP observations)"
HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "content-security-policy-report-only": "CSP-Report-Only",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
    "cross-origin-opener-policy": "COOP",
    "cross-origin-embedder-policy": "COEP",
    "cross-origin-resource-policy": "CORP",
}
COOKIE_FLAGS = ("HttpOnly", "Secure", "SameSite")
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_FOLDED_COOKIE = re.compile(r",\s*[^\s;,=]+\s*=")


def observe(record: dict[str, Any], asset_value: str, *, invalid_response: bool = False) -> dict[str, Any]:
    status = record.get("status_code", record.get("status-code"))
    try:
        status = int(status)
    except (TypeError, ValueError):
        status = None
    observation: dict[str, Any] = {"httpStatus": status, "assessment": "not-assessed"}
    if invalid_response or record.get("failed") or status is None or not 200 <= status < 300:
        return {**observation, "reason": "No usable successful HTTP response"}
    # Redirects to a different host are not evidence for the original asset.
    try:
        try:
            address = ipaddress.ip_address(asset_value)
        except ValueError:
            address = None
        asset = urlsplit("//[" + asset_value + "]" if isinstance(address, ipaddress.IPv6Address) else asset_value if "://" in asset_value else "//" + asset_value)
        response = urlsplit(str(record.get("final_url") or record.get("url") or ""))
        if response.scheme not in ("http", "https") or not response.hostname or not asset.hostname or response.hostname.casefold().rstrip(".") != asset.hostname.casefold().rstrip("."):
            return {**observation, "reason": "Response host is missing or differs from asset"}
        response_port = response.port or (443 if response.scheme == "https" else 80)
        if asset.port is not None and response_port != asset.port:
            return {**observation, "reason": "Response port differs from explicit asset port"}
    except ValueError:
        return {**observation, "reason": "Invalid response or asset URL"}
    raw = record.get("header")
    if not isinstance(raw, dict) or not raw:
        return {**observation, "reason": "Response header map unavailable"}
    headers: dict[str, list[str]] = {}
    for key, value in raw.items():
        if not isinstance(key, str):
            return {**observation, "reason": "Invalid response header map"}
        values = value if isinstance(value, list) else [value]
        if not all(isinstance(item, str) for item in values):
            return {**observation, "reason": "Unsupported response header representation"}
        headers.setdefault(key.lower().replace("_", "-"), []).extend(values)
    observation.update(assessment="observed", scheme=response.scheme,
                       headers={label: any(v.strip() for v in headers.get(key, [])) for key, label in HEADERS.items()})
    # HSTS over cleartext HTTP does not establish an HSTS policy.
    if response.scheme != "https":
        observation["headers"]["HSTS"] = None
    cookie_values = headers.get("set-cookie", [])
    observation["cookies"] = _cookie_observation(cookie_values, "set-cookie" in headers)
    return observation


def _cookie_observation(values: list[str], present: bool) -> dict[str, Any]:
    result: dict[str, Any] = {"setCookieObserved": present, "parsed": 0, "unparsed": 0,
                              "attributes": {flag: 0 for flag in COOKIE_FLAGS},
                              "sameSiteModes": {mode: 0 for mode in ("strict", "lax", "none")}}
    names: list[str] = []
    if present and not values:
        result["unparsed"] = 1
    for value in values:
        # An Expires date contains a comma. A comma followed by another
        # cookie-pair may indicate a lossy flattened header; do not guess.
        if not value.strip() or "\n" in value or "\r" in value or _FOLDED_COOKIE.search(value):
            result["unparsed"] += 1
            continue
        parts = value.split(";")
        name, sep, _ = parts[0].partition("=")
        if not sep or not _TOKEN.fullmatch(name.strip()):
            result["unparsed"] += 1
            continue
        attrs = {}
        for part in parts[1:]:
            key, equal, val = part.strip().partition("=")
            attrs[key.casefold()] = val.strip().casefold() if equal else None
        result["parsed"] += 1
        # Cookie names are technology evidence (framework sessions, WAFs);
        # values never leave the process.
        if name.strip() not in names:
            names.append(name.strip())
        for flag in ("HttpOnly", "Secure"):
            if flag.casefold() in attrs and attrs[flag.casefold()] is None:
                result["attributes"][flag] += 1
        if attrs.get("samesite") in {"strict", "lax", "none"}:
            result["attributes"]["SameSite"] += 1
            result["sameSiteModes"][attrs["samesite"]] += 1
    result["names"] = names
    return result


def summarize(observations: list[dict[str, Any]]) -> str | None:
    observed = [item for item in observations if item["assessment"] == "observed"]
    if not observed:
        return None
    total = len(observed)
    cookies = [item["cookies"] for item in observed]
    parsed = sum(item["parsed"] for item in cookies)
    unknown = sum(item["unparsed"] for item in cookies)
    parts = [f"Cookies (Set-Cookie): {sum(item['setCookieObserved'] for item in cookies)}/{total} responses"]
    parts.extend(f"{flag}: {sum(item['attributes'][flag] for item in cookies)}/{parsed} parsed cookies" if parsed else f"{flag}: not assessed" for flag in COOKIE_FLAGS)
    if parsed:
        parts.append("SameSite modes: " + ", ".join(f"{mode}={sum(item['sameSiteModes'][mode] for item in cookies)}" for mode in ("strict", "lax", "none")))
    if unknown:
        parts.append(f"Unparsed cookie headers: {unknown}")
    for label in HEADERS.values():
        values = [item["headers"][label] for item in observed if item["headers"][label] is not None]
        parts.append(f"{label}: {sum(values)}/{len(values)}" if values else f"{label}: not assessed")
    # No raw header values, cookie names, tokens or URLs are copied here.
    return f"Observed {total}/{len(observations)} HTTP responses. " + "; ".join(parts) + ". Header counts are present/assessed responses; 0 means not observed, not a vulnerability verdict."
