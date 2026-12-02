"""Installation mechanics shared by every installer kind.

``InstallerKit`` owns the local bin layout, downloads, GitHub API access,
archive extraction, virtualenv creation, wrapper scripts and subprocess
execution. Installer kind modules receive a kit instance and stay focused on
their package-manager recipe.
"""
from __future__ import annotations

import json
import platform
import re
import shutil
import shlex
import subprocess
import tarfile
import tempfile
import urllib.error
import urllib.request
import venv
import zipfile
from pathlib import Path
from typing import Any

from techfingerprint.shared.errors import ToolInstallationError

_GITHUB_API = "https://api.github.com"


class InstallerKit:
    def __init__(self, local_bin: Path) -> None:
        self.local_bin = local_bin

    def run(
        self,
        command: list[str],
        *,
        env: dict[str, str] | None = None,
        cwd: Path | None = None,
        timeout: int,
    ) -> None:
        completed = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        if completed.returncode != 0:
            output = "\n".join(part for part in (completed.stdout, completed.stderr) if part).strip()
            raise ToolInstallationError(f"Command {' '.join(command)} failed:\n{output[-4000:]}")

    def download(self, url: str, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "tech-stack-discovery", "Accept": "application/octet-stream"},
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response, destination.open("wb") as output:
                shutil.copyfileobj(response, output)
        except urllib.error.URLError as exc:
            raise ToolInstallationError(f"Download failed for {url}: {exc}") from exc

    def github_json(self, url: str) -> dict[str, Any]:
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "tech-stack-discovery",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code == 403:
                raise ToolInstallationError("GitHub API returned 403; the rate limit may be exhausted.") from exc
            raise ToolInstallationError(f"GitHub API returned HTTP {exc.code}.") from exc
        except urllib.error.URLError as exc:
            raise ToolInstallationError(f"GitHub API request failed: {exc}") from exc

    def download_source(self, repo: str, name: str) -> Path:
        repo_info = self.github_json(f"{_GITHUB_API}/repos/{repo}")
        default_branch = repo_info.get("default_branch", "master")
        archive_url = f"https://codeload.github.com/{repo}/zip/refs/heads/{default_branch}"
        archive_path = self.local_bin / "downloads" / f"{name}-{default_branch}.zip"
        self.download(archive_url, archive_path)
        destination = self.local_bin / "sources" / name
        if destination.exists():
            shutil.rmtree(destination)
        with tempfile.TemporaryDirectory(prefix=f"source-{name}-") as temp_dir:
            temp = Path(temp_dir)
            self.extract_archive(archive_path, temp)
            children = [item for item in temp.iterdir() if item.is_dir()]
            source = children[0] if len(children) == 1 else temp
            shutil.copytree(source, destination)
        return destination

    def select_release_asset(self, assets: list[dict[str, Any]], custom_regex: str | None) -> dict[str, Any] | None:
        machine = platform.machine().lower()
        arch_tokens = {
            "x86_64": ("amd64", "x86_64", "x64"),
            "amd64": ("amd64", "x86_64", "x64"),
            "aarch64": ("arm64", "aarch64"),
            "arm64": ("arm64", "aarch64"),
        }.get(machine, (machine,))
        os_tokens = {"Linux": ("linux",), "Darwin": ("darwin", "macos", "osx", "apple")}.get(platform.system(), ())
        if not os_tokens:
            return None
        candidates = []
        for asset in assets:
            name = asset.get("name", "").lower()
            if custom_regex and not re.search(custom_regex, name):
                continue
            if not any(token in name for token in os_tokens):
                continue
            if not any(re.search(r"(?<![a-z0-9])" + re.escape(token) + r"(?![a-z0-9])", name) for token in arch_tokens):
                continue
            if not name.endswith((".zip", ".tar.gz", ".tgz")):
                continue
            if "checksum" in name or "sha256" in name:
                continue
            candidates.append(asset)
        candidates.sort(key=lambda item: ("musl" in item.get("name", "").lower(), len(item.get("name", ""))))
        return candidates[0] if candidates else None

    def find_binary(self, root: Path, binary: str) -> Path | None:
        exact = [path for path in root.rglob(binary) if path.is_file()]
        if exact:
            return exact[0]
        lowered = binary.lower()
        for path in root.rglob("*"):
            if path.is_file() and path.name.lower() == lowered:
                return path
        return None

    def extract_archive(self, archive: Path, destination: Path) -> None:
        destination.mkdir(parents=True, exist_ok=True)
        if archive.name.endswith(".zip"):
            with zipfile.ZipFile(archive) as handle:
                self._safe_extract_zip(handle, destination)
            return
        if archive.name.endswith((".tar.gz", ".tgz")):
            with tarfile.open(archive, "r:gz") as handle:
                self._safe_extract_tar(handle, destination)
            return
        raise ToolInstallationError(f"Unsupported archive format: {archive.name}")

    @staticmethod
    def _safe_extract_zip(handle: zipfile.ZipFile, destination: Path) -> None:
        root = destination.resolve()
        for member in handle.infolist():
            target = (destination / member.filename).resolve()
            if root != target and root not in target.parents:
                raise ToolInstallationError("Archive contains an unsafe path.")
        handle.extractall(destination)

    @staticmethod
    def _safe_extract_tar(handle: tarfile.TarFile, destination: Path) -> None:
        root = destination.resolve()
        for member in handle.getmembers():
            if not (member.isfile() or member.isdir()):
                raise ToolInstallationError("Archive contains an unsupported file type.")
            target = (destination / member.name).resolve()
            if root != target and root not in target.parents:
                raise ToolInstallationError("Archive contains an unsafe path.")
        handle.extractall(destination)

    def create_venv(self, path: Path) -> None:
        python = path / "bin" / "python"
        try:
            valid = python.exists() and subprocess.run([str(python), "-m", "pip", "--version"], capture_output=True, timeout=30).returncode == 0
        except (OSError, subprocess.SubprocessError):
            valid = False
        if not valid:
            venv.EnvBuilder(with_pip=True, clear=True).create(path)

    @staticmethod
    def version_tuple(value: str) -> tuple[int, ...]:
        parts = []
        for chunk in value.split("."):
            digits = "".join(char for char in chunk if char.isdigit())
            parts.append(int(digits or 0))
        return tuple(parts)

    def write_wrapper(
        self,
        command: str,
        parts: list[str],
        *,
        env: dict[str, str] | None = None,
        raw_tail: bool = False,
    ) -> Path:
        destination = self.local_bin / command
        lines = ["#!/bin/sh", "set -eu"]
        for key, value in (env or {}).items():
            lines.append(f"export {key}={shlex.quote(value)}")
        if raw_tail:
            command_line = "exec " + " ".join(shlex.quote(part) if part != '"$@"' else part for part in parts)
        else:
            command_line = "exec " + " ".join(shlex.quote(part) for part in parts) + ' "$@"'
        lines.append(command_line)
        destination.write_text("\n".join(lines) + "\n", encoding="utf-8")
        destination.chmod(0o755)
        return destination
