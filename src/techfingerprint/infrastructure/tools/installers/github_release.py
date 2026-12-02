"""GitHub release archives with an optional Go-source fallback build."""
from __future__ import annotations

import os
import platform
import shutil
import stat
import tarfile
import tempfile
import zipfile
from pathlib import Path

from techfingerprint.infrastructure.tools.catalog import ToolSpec
from techfingerprint.infrastructure.tools.installers.common import InstallerKit, _GITHUB_API
from techfingerprint.shared.errors import ToolInstallationError


def install(kit: InstallerKit, spec: ToolSpec) -> Path:
    repo = spec.installer["repo"]
    binary = spec.installer.get("binary", spec.command)
    fallback = spec.installer.get("goPackage")
    try:
        release = kit.github_json(f"{_GITHUB_API}/repos/{repo}/releases/latest")
    except ToolInstallationError:
        if fallback:
            return go_install(kit, spec, fallback)
        raise
    assets = release.get("assets", [])
    archive = kit.select_release_asset(assets, spec.installer.get("assetRegex"))
    if archive is None:
        if fallback:
            return go_install(kit, spec, fallback)
        raise ToolInstallationError(f"No archive in latest {repo} release for {platform.system()}/{platform.machine()}.")
    try:
        download_path = kit.local_bin / "downloads" / archive["name"]
        kit.download(archive["browser_download_url"], download_path)
        with tempfile.TemporaryDirectory(prefix=f"install-{spec.command}-") as temp_dir:
            extracted = Path(temp_dir)
            kit.extract_archive(download_path, extracted)
            candidate = kit.find_binary(extracted, binary)
            if candidate is None:
                raise ToolInstallationError(f"Binary {binary} not found in archive {archive['name']}.")
            destination = kit.local_bin / spec.command
            shutil.copy2(candidate, destination)
            destination.chmod(destination.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return destination

    except (ToolInstallationError, OSError, tarfile.TarError, zipfile.BadZipFile):
        if fallback:
            return go_install(kit, spec, fallback)
        raise


def go_install(kit: InstallerKit, spec: ToolSpec, package: str) -> Path:
    go = shutil.which("go")
    if not go:
        raise ToolInstallationError(
            f"No suitable release asset for {spec.name}; Go is unavailable for fallback build."
        )
    env = {**os.environ, "GOBIN": str(kit.local_bin), "GOTOOLCHAIN": "auto"}
    if spec.command == "katana":
        env["CGO_ENABLED"] = "1"
    kit.run([go, "install", package], env=env, timeout=1800)
    destination = kit.local_bin / spec.command
    if not destination.exists():
        raise ToolInstallationError(f"go install finished but did not create {destination}.")
    return destination
