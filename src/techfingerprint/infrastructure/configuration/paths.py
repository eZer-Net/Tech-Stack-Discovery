"""Resource and path resolution.

The project resources (``config/``, ``schemas/``) are located relative to
``config/tools.json`` — never by counting fixed parent levels of this file,
so moving the module inside the package cannot break discovery. The search
walks up from this module's real location and, for installed packages, into
the platform data prefixes.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path


def _has_resources(root: Path) -> bool:
    try:
        return (root / "config" / "tools.json").is_file()
    except OSError:
        return False


def _find_resources(start: Path) -> Path | None:
    """Walk up from ``start`` to the filesystem root looking for resources."""
    for candidate in (start, *start.parents):
        if _has_resources(candidate):
            return candidate
    return None


def _source_root() -> Path | None:
    return _find_resources(Path(__file__).resolve())


def project_root() -> Path:
    override = os.environ.get("TECH_STACK_DISCOVERY_HOME")
    if override:
        return Path(override).expanduser().resolve()
    return _source_root() or Path.cwd().resolve()


def resource_root(root: Path | None = None) -> Path:
    root = root or project_root()
    if _has_resources(root):
        return root
    source = _source_root()
    if source:
        return source
    for prefix in (Path(sys.prefix), Path(sys.base_prefix), Path.home() / ".local"):
        candidate = prefix / "share" / "tech-stack-discovery"
        if _has_resources(candidate):
            return candidate
    raise FileNotFoundError("Tech-Stack-Discovery resources not found; reinstall the package or use the repository checkout.")


def bin_dir() -> Path:
    return project_root() / "bin"


def result_dir() -> Path:
    override = os.environ.get("TECH_STACK_DISCOVERY_RESULTS_DIR")
    return Path(override).expanduser().resolve() if override else project_root() / "Results"


def config_dir() -> Path:
    return resource_root() / "config"
