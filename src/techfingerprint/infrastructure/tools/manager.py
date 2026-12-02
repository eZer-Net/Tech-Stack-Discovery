from __future__ import annotations

from pathlib import Path

from techfingerprint.shared.models import ToolStatus
from techfingerprint.infrastructure.tools.catalog import ToolSpec
from techfingerprint.infrastructure.tools.installer import ToolInstaller
from techfingerprint.infrastructure.tools.resolver import ToolResolver


class ToolManager:
    """Tool resolution and installation with injectable progress callbacks.

    The manager renders nothing itself: the wiring layer (cli) passes
    ``on_install_start``/``on_install_result`` callbacks that receive the
    tool name and the resulting ToolStatus. Silent defaults keep the
    manager usable without a UI.
    """

    def __init__(self, local_bin: Path, specs: list[ToolSpec], *,
                 on_install_start=None, on_install_result=None) -> None:
        self.specs = specs
        self.resolver = ToolResolver(local_bin)
        self.installer = ToolInstaller(local_bin)
        self.on_install_start = on_install_start
        self.on_install_result = on_install_result

    def check_all(self) -> list[ToolStatus]:
        return [self.resolver.resolve(spec) for spec in self.specs]

    def install_missing(self, statuses: list[ToolStatus]) -> list[ToolStatus]:
        by_name = {status.name: status for status in statuses}
        output: list[ToolStatus] = []
        for spec in self.specs:
            current = by_name[spec.name]
            if current.status in {"system", "local"}:
                output.append(current)
                continue

            if self.on_install_start:
                self.on_install_start(spec.name, spec.description)
            try:
                self.installer.install(spec)
                resolved = self.resolver.resolve(spec)
                if resolved.status not in {"system", "local"}:
                    resolved = ToolStatus(
                        spec.name,
                        spec.command,
                        "failed",
                        resolved.path,
                        resolved.version,
                        resolved.message or "Installation finished but readiness check failed.",
                    )
                output.append(resolved)
                if self.on_install_result:
                    self.on_install_result(resolved)
            except Exception as exc:
                failed = ToolStatus(spec.name, spec.command, "failed", message=str(exc))
                output.append(failed)
                if self.on_install_result:
                    self.on_install_result(failed)
        return output
