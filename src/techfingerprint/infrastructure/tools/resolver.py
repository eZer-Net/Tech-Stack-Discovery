from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

from techfingerprint.shared.models import ToolStatus
from techfingerprint.infrastructure.tools.catalog import ToolSpec

_FATAL_MARKERS = (
    "traceback (most recent call last)",
    "missing dependencies",
    "is not installed",
    "modulenotfounderror",
    "importerror",
    "error while loading shared libraries",
    "command not found",
    "cannot load such file",
    "no such file or directory",
    "unknown flag",
    "unrecognized arguments",
    "cannot find module",
)
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


class ToolResolver:
    def __init__(self, local_bin: Path) -> None:
        self.local_bin = local_bin

    def resolve(self, spec: ToolSpec) -> ToolStatus:
        system_path = shutil.which(spec.command)
        if not system_path:
            # Login shells, GUI launches and Homebrew may expose different PATHs.
            system_path = shutil.which(spec.command, path=os.pathsep.join(str(p) for p in (
                Path('/opt/homebrew/bin'), Path('/usr/local/bin'), Path('/usr/bin'),
                Path.home() / '.local/bin', Path.home() / 'bin',
            )))
        if system_path and not spec.installer.get("playwrightChromium"):
            version, valid, reason = self._version(system_path, spec)
            if valid:
                return ToolStatus(spec.name, spec.command, "system", system_path, version)

        local_path = self.local_bin / spec.command
        if local_path.is_file() and os.access(local_path, os.X_OK):
            version, valid, reason = self._version(str(local_path), spec)
            if valid:
                return ToolStatus(spec.name, spec.command, "local", str(local_path), version)
            return ToolStatus(
                spec.name,
                spec.command,
                "failed",
                str(local_path),
                version,
                reason or "Local executable found, but its readiness check failed.",
            )

        if system_path:
            return ToolStatus(
                spec.name,
                spec.command,
                "missing",
                system_path,
                None,
                "Command name found, but output does not match the expected tool.",
            )
        return ToolStatus(spec.name, spec.command, "missing")

    def _version(self, executable: str, spec: ToolSpec) -> tuple[str | None, bool, str | None]:
        command = [executable, *spec.version_args]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=40,
                check=False,
                env={**os.environ, "NO_COLOR": "1", "TERM": "dumb"},
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return str(exc), False, f"Command could not start: {exc}"

        raw_output = "\n".join(part for part in (completed.stdout, completed.stderr) if part).strip()
        output = _ANSI_RE.sub("", raw_output)
        summary = self._meaningful_line(output)
        lowered = output.lower()

        fatal = next((marker for marker in _FATAL_MARKERS if marker in lowered), None)
        if fatal:
            # Include the actual LoadError/ImportError, not just a preceding warning.
            detail = next((line.strip() for line in output.splitlines() if fatal in line.lower()), fatal)
            return summary, False, f"Command failed (exit {completed.returncode}): {detail[:700]}"
        help_probe = any(arg in {"-h", "--help"} for arg in spec.version_args)
        allowed_codes = {0, 2} if help_probe else {0}
        if spec.command == "nerva" and help_probe:
            allowed_codes = {0, 1, 2}
        if completed.returncode not in allowed_codes:
            return summary, False, f"Command returned code {completed.returncode}."
        if not output.strip():
            return summary, False, "Empty readiness response."
        if not spec.expected_tokens:
            valid = bool(re.search(r"\d+\.\d+", output))
            return summary, valid, None if valid else "No version number returned."
        valid = all(token in lowered for token in spec.expected_tokens) if help_probe else any(token in lowered for token in spec.expected_tokens)
        if not help_probe and not re.search(r"\d+\.\d+", output):
            valid = False
        if not valid:
            return summary, False, "Command output lacks expected tool identifiers."
        if spec.installer.get("playwrightChromium"):
            python = self.local_bin / "venvs/wappalyzer/bin/python"
            try:
                browser = subprocess.run([str(python), "-c", "from playwright.sync_api import sync_playwright; p=sync_playwright().start(); b=p.chromium.launch(); b.close(); p.stop()"], env={**os.environ, "PLAYWRIGHT_BROWSERS_PATH": str(self.local_bin / "playwright-browsers")}, capture_output=True, text=True, timeout=90)
                if browser.returncode:
                    return summary, False, (browser.stderr or browser.stdout)[-1000:]
            except (OSError, subprocess.SubprocessError) as exc:
                return summary, False, f"Chromium launch failed: {exc}"
        if help_probe and spec.installer.get("kind") == "python_package":
            package = spec.installer["package"]
            python = self.local_bin / "venvs" / spec.command / "bin/python"
            if python.is_file():
                try:
                    meta = subprocess.run([str(python), "-c", "import importlib.metadata as m,sys; print(m.version(sys.argv[1]))", package], capture_output=True, text=True, timeout=15)
                    if meta.returncode == 0:
                        summary = meta.stdout.strip() + " | help check passed"
                except (OSError, subprocess.SubprocessError):
                    pass
        if help_probe and summary and "help check passed" not in summary:
            summary = "help check passed | " + summary
        return summary, True, None

    @staticmethod
    def _meaningful_line(output: str) -> str | None:
        lines = [" ".join(line.split()) for line in output.splitlines() if line.strip()]
        if not lines:
            return None
        preferred = [
            line for line in lines
            if re.search(r"\b(version|v\d|usage|current|engine)\b", line, flags=re.IGNORECASE)
        ]
        candidates = preferred or [line for line in lines if any(char.isalnum() for char in line)]
        return (candidates[0] if candidates else lines[0])[:500]
