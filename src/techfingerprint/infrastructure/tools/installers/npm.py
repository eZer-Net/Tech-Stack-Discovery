"""npm package installations under a dedicated prefix."""
from __future__ import annotations

import os
import shutil
from pathlib import Path

from techfingerprint.infrastructure.tools.catalog import ToolSpec
from techfingerprint.infrastructure.tools.installers.common import InstallerKit
from techfingerprint.shared.errors import ToolInstallationError


def install_package(kit: InstallerKit, spec: ToolSpec) -> Path:
    npm = shutil.which("npm")
    if not npm:
        raise ToolInstallationError("npm not found. Install Node.js/npm and retry local installation.")
    prefix = kit.local_bin / "npm"
    kit.run([npm, "install", "--engine-strict", "--prefix", str(prefix), spec.installer["package"]], timeout=1800)
    entry = prefix / "node_modules" / ".bin" / spec.installer.get("entrypoint", spec.command)
    if not entry.exists():
        raise ToolInstallationError(f"npm package did not create entrypoint {entry}.")
    return kit.write_wrapper(spec.command, [str(entry), '"$@"'], env={"PATH": str(Path(shutil.which("node") or npm).parent) + os.pathsep + os.environ.get("PATH", "")}, raw_tail=True)
