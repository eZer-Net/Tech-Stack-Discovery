"""System packages: Homebrew formulas on macOS, apt downloads elsewhere."""
from __future__ import annotations

import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

from techfingerprint.infrastructure.tools.catalog import ToolSpec
from techfingerprint.infrastructure.tools.installers.common import InstallerKit
from techfingerprint.shared.errors import ToolInstallationError


def install_debian(kit: InstallerKit, spec: ToolSpec) -> Path:
    if platform.system() == "Darwin":
        brew = shutil.which("brew")
        if not brew or not spec.installer.get("brewFormula"):
            raise ToolInstallationError("Installation on macOS requires Homebrew and the corresponding formula.")
        formula = spec.installer["brewFormula"]
        kit.run([brew, "install", formula], timeout=1800)
        prefix = subprocess.check_output([brew, "--prefix", formula], text=True).strip()
        entry = Path(prefix) / "bin" / spec.command
        if not entry.is_file():
            raise ToolInstallationError(f"Homebrew did not create {entry}.")
        return kit.write_wrapper(spec.command, [str(entry)])
    apt_get = shutil.which("apt-get")
    dpkg_deb = shutil.which("dpkg-deb")
    if not apt_get or not dpkg_deb:
        raise ToolInstallationError("Local Debian package extraction requires apt-get and dpkg-deb.")
    packages = spec.installer["packages"]
    package_root = kit.local_bin / "packages" / spec.command
    package_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"apt-{spec.command}-") as temp_dir:
        kit.run([apt_get, "download", *packages], cwd=Path(temp_dir), timeout=1800)
        debs = list(Path(temp_dir).glob("*.deb"))
        if not debs:
            raise ToolInstallationError("apt-get download did not retrieve .deb files.")
        for deb in debs:
            kit.run([dpkg_deb, "-x", str(deb), str(package_root)], timeout=600)
    entry = package_root / spec.installer["entrypoint"]
    if not entry.exists():
        raise ToolInstallationError(f"Entry {entry} not found in extracted package.")
    env = {}
    if spec.installer.get("dataDir"):
        env[spec.installer["dataEnv"]] = str(package_root / spec.installer["dataDir"])
    return kit.write_wrapper(spec.command, [str(entry), '"$@"'], env=env, raw_tail=True)
