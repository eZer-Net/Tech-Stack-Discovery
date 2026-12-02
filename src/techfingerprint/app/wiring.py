"""Central wiring of the application layer.

One place that builds the services a run needs and connects them to UI
callbacks. Every builder is a plain factory: each call creates a fresh
instance, so every scan (or HAR import) owns its own state — no global
singletons, no DI container. Workflows call these builders and then only
coordinate the scenario.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from techfingerprint.infrastructure.events import EventWriter
from techfingerprint.infrastructure.runtime.runner import CommandRunner
from techfingerprint.infrastructure.tools.manager import ToolManager
from techfingerprint.services.analysis import EvidenceStore, TechnologyEngine, match_header_signatures, observe
from techfingerprint.services.artifacts import ArtifactStore
from techfingerprint.services.reporting import ReportEngine
from techfingerprint.ui.components.status import print_install_result, print_install_start
from techfingerprint.ui.diagnostics import configure_sink
from techfingerprint.ui.presenter import present_page_processed, present_report_categories


def tool_manager(specs, local_bin: Path) -> ToolManager:
    """Build the ToolManager with console progress callbacks attached."""
    return ToolManager(local_bin, specs,
                       on_install_start=print_install_start,
                       on_install_result=print_install_result)


def command_runner(workspace, policy) -> CommandRunner:
    """Paced subprocess runner logging to the run's commands journal."""
    return CommandRunner(workspace.logs / 'commands.jsonl', operation_pause=policy.pause_seconds)


def artifact_store(workspace) -> ArtifactStore:
    """Connect the artifact store to the two response evidence observers."""
    return ArtifactStore(workspace.artifacts, security_observer=observe,
                         header_observer=match_header_signatures)


def evidence_store(workspace) -> EvidenceStore:
    """Evidence journal of the run."""
    return EvidenceStore(workspace.logs / 'evidence' / 'evidence.jsonl')


def technology_engine(policy, store, evidence, workspace, tools, runner) -> TechnologyEngine:
    """Technology engine over the run's stores and tool paths."""
    return TechnologyEngine(store, evidence, policy, runner, workspace.logs, tools)


def report_engine(workspace, analysis_result, on_categories=None) -> ReportEngine:
    """Report engine over prepared analysis results, wired to the console."""
    return ReportEngine(workspace, analysis_result,
                        on_categories=present_report_categories if on_categories is None else on_categories)


def collection_engine(policy, budget, store, workspace) :
    """Collection engine emitting page events to the console presenter."""
    from techfingerprint.services.collection import CollectionEngine
    return CollectionEngine(policy, budget, store, workspace.logs, on_page=present_page_processed)


@dataclass
class RunServices:
    """The service bundle of one run (scan or HAR import).

    Fresh per run: stores, journals and the technology engine share the
    run's workspace and are never reused across runs.
    """
    runner: CommandRunner
    store: ArtifactStore
    evidence: EvidenceStore
    technology: TechnologyEngine
    events: EventWriter


def build_services(workspace, policy, tools=None, runner=None) -> RunServices:
    """Build the full service bundle for one run in ``workspace``."""
    configure_sink(workspace.logs / 'ui-display-errors.jsonl')
    runner = runner if runner is not None else command_runner(workspace, policy)
    store = artifact_store(workspace)
    evidence = evidence_store(workspace)
    return RunServices(
        runner=runner,
        store=store,
        evidence=evidence,
        technology=technology_engine(policy, store, evidence, workspace, tools or {}, runner),
        events=EventWriter(workspace.logs),
    )
