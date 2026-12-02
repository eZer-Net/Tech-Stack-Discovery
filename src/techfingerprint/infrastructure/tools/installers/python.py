"""Python package (isolated venv) and Python source installations."""
from __future__ import annotations

import os
import shutil
from pathlib import Path

from techfingerprint.infrastructure.tools.catalog import ToolSpec
from techfingerprint.infrastructure.tools.installers.common import InstallerKit
from techfingerprint.shared.errors import ToolInstallationError


def install_package(kit: InstallerKit, spec: ToolSpec) -> Path:
    package = spec.installer["package"]
    command = spec.installer.get("entrypoint", spec.command)
    venv_dir = kit.local_bin / "venvs" / spec.command
    if spec.command == "droopescan":
        interpreter = os.environ.get("TECH_STACK_DROOPESCAN_PYTHON") or shutil.which("python3.11")
        if not interpreter:
            raise ToolInstallationError("Droopescan requires isolated Python 3.11; run ./install.sh first.")
        kit.run([interpreter, "-c", "import sys; assert sys.version_info[:2] == (3, 11)"], timeout=30)
        # Replace old Python 3.12+ environments, including incomplete imp shims.
        if venv_dir.exists():
            shutil.rmtree(venv_dir)
        kit.run([interpreter, "-m", "venv", str(venv_dir)], timeout=600)
    else:
        kit.create_venv(venv_dir)
    python = venv_dir / "bin" / "python"
    kit.run([str(python), "-m", "pip", "install", "--upgrade", "pip", "setuptools<81" if spec.command == "droopescan" else "setuptools", "wheel"], timeout=900)
    kit.run([str(python), "-m", "pip", "install", package], timeout=1800)
    kit.run([str(python), "-m", "pip", "check"], timeout=120)
    if spec.installer.get("playwrightChromium"):
        kit.run([str(python), "-m", "pip", "install", "playwright"], timeout=900)
        env = {**os.environ, "PLAYWRIGHT_BROWSERS_PATH": str(kit.local_bin / "playwright-browsers")}
        kit.run([str(python), "-m", "playwright", "install", "chromium"], env=env, timeout=1800)
        kit.run([str(python), "-c", "from playwright.sync_api import sync_playwright; p=sync_playwright().start(); b=p.chromium.launch(); b.close(); p.stop()"], env=env, timeout=90)
        return kit.write_wrapper(
            spec.command,
            [str(venv_dir / "bin" / command), '"$@"'],
            env={"PLAYWRIGHT_BROWSERS_PATH": str(kit.local_bin / "playwright-browsers")},
            raw_tail=True,
        )
    entry = venv_dir / "bin" / command
    if not entry.exists():
        raise ToolInstallationError(f"Python package {package} did not create entrypoint {command}.")
    return kit.write_wrapper(spec.command, [str(entry), '"$@"'], raw_tail=True)


def install_source(kit: InstallerKit, spec: ToolSpec) -> Path:
    repo = spec.installer["repo"]
    source_dir = kit.download_source(repo, spec.command)
    venv_dir = kit.local_bin / "venvs" / spec.command
    kit.create_venv(venv_dir)
    pip = venv_dir / "bin" / "pip"
    kit.run([str(pip), "install", "--upgrade", "pip", "setuptools", "wheel"], timeout=900)
    requirements = source_dir / spec.installer.get("requirements", "requirements.txt")
    if requirements.exists():
        kit.run([str(pip), "install", "-r", str(requirements)], timeout=1800)
    if spec.installer.get("installProject", False):
        kit.run([str(pip), "install", str(source_dir)], timeout=1800)
    entry = source_dir / spec.installer["entrypoint"]
    if not entry.exists():
        raise ToolInstallationError(f"Entry {entry.name} not found in {repo} source.")
    return kit.write_wrapper(
        spec.command,
        [str(venv_dir / "bin" / "python"), str(entry), '"$@"'],
        raw_tail=True,
    )
