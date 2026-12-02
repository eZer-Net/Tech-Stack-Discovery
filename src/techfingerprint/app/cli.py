"""Command-line entry point of the application.

Parses arguments, drives startup readiness through ``bootstrap``, collects
input, prepares the workspace and dispatches to the user-facing workflows.
Exit codes: 0 success, 2 configuration/readiness failure.
"""
from __future__ import annotations
import argparse, sys
from dataclasses import replace
from pathlib import Path
from techfingerprint.infrastructure.configuration.paths import config_dir, result_dir
from techfingerprint.infrastructure.workspace import create_workspace, initialize_workspace
from techfingerprint.services.input import load_raw_report, normalize_report, parse_manual_assets, validate_report
from techfingerprint.ui.views import startup
from techfingerprint.ui.views.asset_input import collect_input
from techfingerprint.infrastructure.tools.catalog import load_tool_catalog
from techfingerprint.infrastructure.filesystem.io import write_json
from techfingerprint.app import bootstrap

def build_parser():
    p = argparse.ArgumentParser(prog='tech-stack-discovery', description='Artifact-first technology discovery for explicitly authorized assets.')
    s = p.add_mutually_exclusive_group()
    s.add_argument('--input', type=Path)
    s.add_argument('--asset', action='append', default=[])
    s.add_argument('--har', type=Path)
    from techfingerprint import __version__
    p.add_argument('--version', action='version', version=__version__)
    p.add_argument('--har-origin')
    p.add_argument('--path-catalog', type=Path, help='Offline HAR only: compare captured paths to an existing path list; no requests')
    p.add_argument('--config', type=Path)
    p.add_argument('--depth', help='Page navigation depth: non-negative integer or unlimited (other budgets remain)')
    p.add_argument('--artifact-depth', help='Artifact chain depth: 1 = artifacts of each page only (default), N also follows their imports N-1 levels deeper, 0 = pages only, unlimited = until no new artifacts')
    p.add_argument('--results-dir', type=Path)
    p.add_argument('--check-tools', action='store_true')
    p.add_argument('--install-missing', action='store_true')
    p.add_argument('--require-all-tools', action='store_true')
    p.add_argument('--prepare-only', action='store_true')
    p.add_argument('--non-interactive', '--defaults', dest='non_interactive', action='store_true')
    p.add_argument('--skip-tool-check', action='store_true', help=argparse.SUPPRESS)
    p.add_argument('--show-tools', action='store_true')
    return p

def parse_depth(value):
    value = value.strip().lower()
    if value == 'unlimited':
        return -1
    if not value.isdecimal():
        raise ValueError('Depth must be a non-negative integer or unlimited')
    return int(value)

def main(argv=None):
    args = build_parser().parse_args(argv)
    from techfingerprint import __version__
    startup.app_header(__version__)
    try:
        policy = bootstrap.load_policy(args.config,
                                       depth=parse_depth(args.depth) if args.depth is not None else None,
                                       artifact_depth=parse_depth(args.artifact_depth) if args.artifact_depth is not None else None)
        specs = load_tool_catalog(config_dir() / 'tools.json')
        if args.check_tools or args.install_missing:
            code = bootstrap.tool_readiness(args, specs)
            return 0 if code is None else code
        if args.path_catalog and not args.har:
            raise ValueError('--path-catalog is only available for offline HAR analysis')
        if args.har or args.har_origin:
            if not args.har or not args.har_origin:
                raise ValueError('--har and --har-origin must be supplied together')
            from techfingerprint.app.workflows.har_import import import_capture
            return import_capture(args.har, args.har_origin, args.results_dir or result_dir(), policy, path_catalog=args.path_catalog)
        statuses = []
        if not args.skip_tool_check:
            code, statuses = bootstrap.scan_readiness(specs)
            if code is not None:
                return code
        if args.input:
            raw = load_raw_report(args.input)
            report, issues = validate_report(raw)
            source = str(args.input)
        elif args.asset:
            report = parse_manual_assets(args.asset)
            raw = report.to_dict()
            report, issues = validate_report(raw)
            source = 'manual'
        elif args.non_interactive or not sys.stdin.isatty():
            raise ValueError('Specify --input, --asset or --har')
        else:
            report, raw, issues, source = collect_input(load_raw_report, validate_report, parse_manual_assets)
            if report is not None and source == 'manual':
                report, validation = validate_report(report.to_dict())
                issues = [*issues, *validation]
        if issues:
            startup.validation_issues(issues)
        if report is None or not report.assets:
            raise ValueError('No valid assets')
        if (args.depth is None or args.artifact_depth is None) and not args.non_interactive and sys.stdin.isatty():
            max_depth, max_artifact_depth = startup.scan_configuration(
                policy, args.depth is None, args.artifact_depth is None, parse_depth)
            policy = replace(policy, max_depth=max_depth, max_artifact_depth=max_artifact_depth)
        report = normalize_report(report)
        ws = create_workspace(args.results_dir or result_dir(), report)
        initialize_workspace(ws, raw_input=raw, normalized_report=report, source=source)
        startup.validation_stage(report, policy, source, args.config or config_dir() / 'collection.json')
        if args.prepare_only:
            startup.prepared(ws)
            return 0
        write_json(ws.logs / 'tools.json', {'tools': [s.to_dict() for s in statuses]})
        tools = {s.command: s.path for s in statuses if s.status in ('system', 'local') and s.path}
        from techfingerprint.app.workflows.scan import ScanOrchestrator
        return ScanOrchestrator(report, ws, policy, manual=source == 'manual', tools=tools).run()
    except (ValueError, OSError, ImportError) as exc:
        startup.startup_error(str(exc))
        return 2
