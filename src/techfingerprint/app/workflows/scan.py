"""Unified scan workflow: collection, analysis, aggregation, reporting.

The orchestrator coordinates the scenario: services are built once per run
by ``app/wiring.py`` (fresh state each run) and the orchestrator drives
them through the stages, handing typed events to the UI presenter. Console
rendering happens only through the UI package.
"""
from dataclasses import asdict
from techfingerprint.services.analysis import category, prepare_results
from techfingerprint.services.collection import Budget, InfrastructureCollector
from techfingerprint.services.scope import ServiceRouter
from techfingerprint.app.wiring import build_services, collection_engine, report_engine
from techfingerprint.shared.models import ServiceEndpoint
from techfingerprint.ui.presenter import present_report_categories
from techfingerprint.ui.views import stages
from techfingerprint.infrastructure.filesystem.io import write_json
import json
from collections import Counter

class ScanOrchestrator:

    def __init__(self, report, workspace, policy, manual=False, tools=None):
        self.report = report
        self.workspace = workspace
        self.policy = policy
        self.manual = manual
        self.tools = tools or {}
        services = build_services(workspace, policy, self.tools)
        self.runner = services.runner
        self.store = services.store
        self.evidence = services.evidence
        self.technology = services.technology
        self.events = services.events

    def event(self, stage, **data):
        self.events.pipeline(stage, **data)

    def run(self):
        ws = self.workspace
        results = []
        limited = False
        stop_run = False
        stages.collection_stage(self.report.assets, self.policy.max_depth, self.policy.max_artifact_depth)
        self.event('collection-start')
        for asset in self.report.assets:
            budget = Budget(self.policy, self.runner)
            reasons = []
            endpoints = []
            if stop_run:
                limited = True
                results.append({'assetId': asset.id, 'status': 'skipped', 'reasons': ['run stopped on HTTP 429']})
                continue
            ports = []
            if asset.type == 'ip':
                infra = InfrastructureCollector(self.policy, self.runner, ws.logs / 'artifacts' / 'network', self.tools.get('nmap'))
                ports, reason = infra.ports(asset, self.manual)
                if reason:
                    reasons.append(reason)
                if not ports:
                    reasons.append('no open port observations')
                for p in ports:
                    self.events.service({'assetId': asset.id, **p.to_dict(), 'applicationProtocol': p.application_protocol})
                    if p.service:
                        host = f'[{asset.value}]' if ':' in asset.value else asset.value
                        ep = ServiceEndpoint(asset, f'http://{host}:{p.port}/', p.port, p.protocol)
                        self.technology.emit(ep, p.service, p.version, 'likely', 'Imported port observation' if not self.manual else 'Nmap service observation', category(p.service, 'infrastructure'))
            bindings = [b.port for b in self.report.port_bindings if b.asset_id == asset.id and b.protocol == 'tcp']
            try:
                endpoints = ServiceRouter().endpoints(asset, ports, bindings)
            except ValueError:
                reasons.append('invalid endpoint')
            for endpoint in endpoints:
                self.events.scope({'assetId': asset.id, 'serviceId': endpoint.key, 'port': endpoint.port})
            engine = collection_engine(self.policy, budget, self.store, ws)
            for endpoint in endpoints:
                if self.policy.max_requests_per_asset >= 0 and budget.requests >= self.policy.max_requests_per_asset:
                    reasons.append('request budget exhausted')
                    break
                outcome = engine.collect(endpoint, point_only=not self.manual and asset.type == 'url')
                reasons.extend(outcome.reasons)
                if outcome.stop_requested:
                    stop_run = True
                    break
            reasons = list(dict.fromkeys(reasons))
            decisions = dict(Counter(r['decision'] for r in self.store.references if r['assetId'] == asset.id))
            limited |= bool(reasons)
            self.event('asset-collected', assetId=asset.id, requests=budget.requests, reasons=reasons)
            probe_stats = (f"Path probe (fallback): {engine.stats['probe_hits']} hits / {engine.stats['probe_candidates']} candidates"
                           if engine.stats.get('probe_candidates') else None)
            if probe_stats and engine.stats.get('probe_fallback_rounds'):
                probe_stats += f" after {engine.stats['probe_fallback_rounds']} fallback round(s)"
            if probe_stats and engine.stats.get('probe_stopped_early'):
                probe_stats += ' (stopped early: uniform misses)'
            if engine.stats.get('probe_skipped_status'):
                probe_stats = f"Path probe skipped: seed returned HTTP {engine.stats['probe_skipped_status']}"
            form_stats = (f"Forms: {engine.stats['forms_submitted']} submitted / {engine.stats['forms_declared']} declared"
                          if engine.stats.get('forms_declared') else None)
            discovery_stats = [s for s in (probe_stats, form_stats) if s]
            if engine.stats.get('redirect_only_endpoints'):
                discovery_stats.append(f"Redirect-only endpoints skipped: {engine.stats['redirect_only_endpoints']}")
            results.append({'assetId': asset.id, 'status': 'partial' if reasons else 'completed', 'requests': budget.requests, 'bytes': budget.bytes, 'reasons': reasons, 'referenceDecisions': decisions, 'pathProbe': dict(engine.stats) if engine.stats else {}})
            stages.asset_summary(asset.value, budget.requests, sum(decisions.values()),
                                 sum((a.endpoint.asset.id == asset.id for a in self.store.items)),
                                 decisions, discovery_stats, reasons)
        def _on_analysis_start():
            self.event('analysis-start')

        def _on_analysis_finish(issues):
            nonlocal limited
            limited |= bool(issues)
            self.event('analysis-finish', evidence=len(self.evidence.items), analyzerIssues=issues)

        analysis_events, analyzer_issues = stages.technology_stage(
            len(self.store.items),
            ('Static Analyzer', 'Header Analyzer', 'Package Analyzer', 'Cookie Signature Analyzer'),
            _on_analysis_start,
            self.technology.analyze,
            lambda: [json.loads(line) for line in (ws.logs / 'analyzer-events.jsonl').read_text().splitlines() if line],
            _on_analysis_finish,
            lambda: len(self.evidence.items))
        category_events = []
        count = 0
        error = None
        try:
            # Report category blocks are collected as typed events and
            # rendered after the aggregation block — the exact console
            # ordering of the captured-stdout era, without the capture.
            count = report_engine(ws, prepare_results(self.evidence, self.store), on_categories=category_events.append).write()
        except ValueError as exc:
            error = str(exc)
            limited = True
        confidence = Counter(e.confidence for e in self.evidence.items)
        ordered = [('Certain', 'certain'), ('Likely', 'likely'), ('Unsure', 'unsure')]
        confidence_pairs = [(label, confidence.get(key, 0)) for label, key in ordered]
        confidence_pairs += [(key, value) for key, value in confidence.items() if key not in ('certain', 'likely', 'unsure')]
        stages.aggregation_stage(len(self.evidence.items), count, confidence_pairs)
        for event in category_events:
            present_report_categories(event)
        data = json.loads((ws.logs / 'run.json').read_text())
        data.update({'mode': 'unified', 'status': 'failed' if error else 'completed', 'coverage': 'partial' if limited else 'within-policy', 'settings': asdict(self.policy), 'assets': results, 'artifactCount': len(self.store.items), 'referenceCount': len(self.store.references), 'technologiesCount': count, 'reportError': error, 'analyzerIssues': analyzer_issues})
        write_json(ws.logs / 'run.json', data)
        self.event('report-finish', count=count, error=error)
        stages.report_stage(
            count, len(self.store.items), data['coverage'] == 'partial', analyzer_issues,
            sum(item.get('status') == 'completed' for item in analysis_events),
            sum(item.get('status') == 'skipped' for item in analysis_events),
            ws.final_report, ws.logs, error)
        return 2 if error else 0
