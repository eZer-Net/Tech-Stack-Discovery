"""Startup responsibilities: policy loading, tool readiness, runtime preflight.

The CLI entry point stays a thin dispatcher; every decision about
configuration sources, CLI overrides and the readiness contract lives
here.
"""
from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path

from techfingerprint.infrastructure.configuration.paths import bin_dir, config_dir
from techfingerprint.infrastructure.configuration.settings import CollectionPolicy
from techfingerprint.ui.views import environment
from techfingerprint.app.wiring import tool_manager


def load_policy(config_path: Path | None, depth=None, artifact_depth=None) -> CollectionPolicy:
    """Load the validated policy from config and apply CLI depth overrides."""
    policy = CollectionPolicy.load(config_path or config_dir() / 'collection.json')
    if depth is not None:
        policy = replace(policy, max_depth=depth)
    if artifact_depth is not None:
        policy = replace(policy, max_artifact_depth=artifact_depth)
    return policy


def tool_readiness(args, specs) -> int | None:
    """Check (and optionally install) tools, then verify the Python runtime.

    Prints the tool cards and the environment check. Returns an exit code
    when the process must stop here; ``None`` when the scan may continue.
    """
    manager = tool_manager(specs, bin_dir())
    statuses = manager.check_all()
    if args.install_missing:
        statuses = manager.install_missing(statuses)
    environment.tool_cards(statuses, {s.name: s.description for s in specs})
    from techfingerprint.infrastructure.runtime.preflight import runtime_issues
    missing_runtime = runtime_issues()
    environment.python_check(sys.executable, missing_runtime)
    if missing_runtime:
        return 2
    return 2 if any((s.status not in ('system', 'local') and (args.require_all_tools or not next((spec.optional for spec in specs if spec.name == s.name))) for s in statuses)) else None


def scan_readiness(specs):
    """Pre-scan readiness: runtime modules and required tools.

    Returns (exit_code, statuses): the code is set when the process must
    stop here; statuses carry the resolved tool cards for the tools.json
    journal. Exit code ``None`` means the scan may continue.
    """
    from techfingerprint.infrastructure.runtime.preflight import runtime_issues
    problems = runtime_issues()
    environment.python_check(sys.executable, problems)
    statuses = tool_manager(specs, bin_dir()).check_all()
    environment.tool_cards(statuses, {s.name: s.description for s in specs})
    missing = [s.name for s in statuses if s.status not in ('system', 'local')]
    if problems or missing:
        environment.installation_required(missing)
        return 2, statuses
    return None, statuses
