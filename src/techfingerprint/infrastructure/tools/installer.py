"""Facade dispatching tool installations to per-kind installer modules.

``ToolInstaller`` keeps the public contract (constructor layout, ``install``
returning the executable path, install records) while every installer kind
lives in ``techfingerprint.infrastructure.tools.installers``.
"""
from __future__ import annotations

import json
from pathlib import Path

from techfingerprint.infrastructure.tools.catalog import ToolSpec
from techfingerprint.infrastructure.tools.installers import common, github_release, npm, python as python_kind, ruby, system
from techfingerprint.shared.errors import ToolInstallationError


class ToolInstaller:
    def __init__(self, local_bin: Path) -> None:
        self.local_bin = local_bin
        self.local_bin.mkdir(parents=True, exist_ok=True)
        (self.local_bin / "sources").mkdir(exist_ok=True)
        (self.local_bin / "venvs").mkdir(exist_ok=True)
        (self.local_bin / "downloads").mkdir(exist_ok=True)
        (self.local_bin / "install-records").mkdir(exist_ok=True)

    def install(self, spec: ToolSpec) -> Path:
        kind = spec.installer.get("kind")
        kit = common.InstallerKit(self.local_bin)
        try:
            if kind == "github_release":
                path = github_release.install(kit, spec)
            elif kind == "go_package":
                path = github_release.go_install(kit, spec, spec.installer["package"])
            elif kind == "python_package":
                path = python_kind.install_package(kit, spec)
            elif kind == "python_source":
                path = python_kind.install_source(kit, spec)
            elif kind == "npm_package":
                path = npm.install_package(kit, spec)
            elif kind == "ruby_gem":
                path = ruby.install_gem(kit, spec)
            elif kind == "ruby_source":
                path = ruby.install_source(kit, spec)
            elif kind == "debian_package":
                path = system.install_debian(kit, spec)
            else:
                raise ToolInstallationError(f"No local installer configured for {spec.name}.")
        except ToolInstallationError:
            raise
        except Exception as exc:
            raise ToolInstallationError(f"Could not install {spec.name}: {exc}") from exc
        self._write_record(spec, path)
        return path

    def _write_record(self, spec: ToolSpec, path: Path) -> None:
        record = {
            "name": spec.name,
            "command": spec.command,
            "path": str(path),
            "installer": spec.installer,
        }
        record_path = self.local_bin / "install-records" / f"{spec.command}.json"
        record_path.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
