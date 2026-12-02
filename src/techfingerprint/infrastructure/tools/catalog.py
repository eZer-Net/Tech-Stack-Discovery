from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    command: str
    description: str
    category: str
    optional: bool
    version_args: tuple[str, ...]
    expected_tokens: tuple[str, ...]
    installer: dict[str, Any]


def load_tool_catalog(path: Path) -> list[ToolSpec]:
    with path.open("r", encoding="utf-8") as handle:
        raw = json.load(handle)
    tools = raw.get("tools")
    if not isinstance(tools, list):
        raise ValueError("config/tools.json must contain a tools array.")
    output: list[ToolSpec] = []
    for item in tools:
        output.append(
            ToolSpec(
                name=item["name"],
                command=item["command"],
                description=item.get("description", ""),
                category=item.get("category", "other"),
                optional=bool(item.get("optional", True)),
                version_args=tuple(item.get("versionArgs", ["--version"])),
                expected_tokens=tuple(token.lower() for token in item.get("expectedTokens", [])),
                installer=dict(item.get("installer", {})),
            )
        )
    return output
