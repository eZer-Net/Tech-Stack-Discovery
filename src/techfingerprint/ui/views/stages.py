"""Console views of the pipeline stages.

Each function renders one framed stage (or the per-asset summary) from
structured data the workflows prepare. No policy or network decisions are
made here: a redesign of the console happens entirely inside ``ui``.
"""
from techfingerprint.ui.components.block import print_block
from techfingerprint.ui.console import ConsoleBlock, format_depth


def collection_stage(assets, max_depth, max_artifact_depth) -> None:
    """``[2/5] ARTIFACT COLLECTION`` header block.

    ``max_depth`` / ``max_artifact_depth`` are the raw policy limits; the
    display formatting (``unlimited`` sentinel) happens here in the view.
    """
    with ConsoleBlock('[2/5] ARTIFACT COLLECTION') as block:
        pairs = [('Assets', len(assets)),
                 ('Page depth', format_depth(max_depth)),
                 ('Artifact depth', format_depth(max_artifact_depth))]
        if len(assets) == 1:
            pairs.append(('Asset', assets[0].value))
        block.fields(*pairs)
        block.blank()
        block.text('Collection started...')


def asset_summary(asset_value, requests, references, artifacts, decisions, discovery_stats, reasons) -> None:
    """Per-asset post-collection summary block."""
    with ConsoleBlock(asset_value) as block:
        block.fields(('Requests', requests),
                     ('References', references),
                     ('Artifacts', artifacts))
        block.blank()
        block.section('DISCOVERY')
        block.fields(('Out of scope', decisions.get('outside-origin', 0)),
                     ('Linked dependencies', decisions.get('queued-dependency', 0)),
                     ('Depth-limited', decisions.get('depth-limit', 0)),
                     ('Point URL navigation skipped', decisions.get('point-url', 0)),
                     indent=2)
        for stat in discovery_stats:
            block.text(stat, indent=2)
        block.blank()
        if reasons:
            block.field('Coverage', 'Partial', role='yellow')
            for reason in reasons:
                block.warning(reason, indent=2)
        else:
            block.field('Coverage', 'Within policy', role='green')


def technology_stage(artifacts_count, analyzer_names, on_start, analyze, read_events,
                     on_finish, evidence_count):
    """``[3/5] TECHNOLOGY IDENTIFICATION`` block.

    The stage interleaves journal events with console bytes, so the
    callbacks carry the exact original ordering: ``on_start`` fires the
    analysis-start event before ``analyze()`` runs, ``on_finish`` fires
    analysis-finish (with the issue rows) after the status lines and
    before the RESULTS section. ``evidence_count`` is a callable because
    the evidence is produced inside ``analyze()``. Returns the raw
    analyzer event rows and the failed/missing subset for the
    orchestrator's coverage bookkeeping.
    """
    with ConsoleBlock('[3/5] TECHNOLOGY IDENTIFICATION') as block:
        block.section('INPUT')
        block.field('Artifacts', artifacts_count, indent=2)
        block.blank()
        block.section('ANALYZERS')
        for analyzer in analyzer_names:
            block.text(analyzer, indent=2)
        if on_start is not None:
            on_start()
        analyze()
        analysis_events = read_events()
        for item in analysis_events:
            tool, status = item.get('tool', 'analyzer'), item.get('status')
            reason = item.get('reason')
            if status == 'completed':
                block.success(f'{tool} run completed', indent=2)
            elif status == 'failed':
                block.error(f'{tool} run failed', indent=2)
            elif status == 'missing':
                block.error(f'{tool} not available', indent=2)
            else:
                block.text(f'{tool} : skipped{f" ({reason})" if reason else ""}', indent=2, role='gray')
        analyzer_issues = [item for item in analysis_events if item.get('status') in ('failed', 'missing')]
        if on_finish is not None:
            on_finish(analyzer_issues)
        block.blank()
        block.section('RESULTS')
        block.fields(('Evidence collected', evidence_count()),
                     ('Analyzer issues', len(analyzer_issues)), indent=2)
        return analysis_events, analyzer_issues


def aggregation_stage(evidence_count, technologies, confidence_pairs) -> None:
    """``[4/5] EVIDENCE AGGREGATION`` block."""
    with ConsoleBlock('[4/5] EVIDENCE AGGREGATION') as block:
        block.fields(('Evidence records', evidence_count), ('Technologies', technologies))
        block.blank()
        block.section('CONFIDENCE')
        block.fields(*confidence_pairs, indent=2)


def report_stage(technologies, artifacts, coverage_partial, analyzer_issues,
                 external_runs, external_skips, report_path, logs_path, error) -> None:
    """``[5/5] REPORT GENERATION`` final block."""
    with ConsoleBlock('[5/5] REPORT GENERATION') as block:
        block.section('SCAN RESULTS')
        coverage_label = 'Partial' if coverage_partial else 'Within policy'
        block.fields(('Technologies', technologies),
                     ('Artifacts', artifacts),
                     ('Coverage', coverage_label),
                     roles={'Coverage': 'yellow' if coverage_partial else 'green'},
                     indent=2)
        block.blank()
        block.section('ANALYZERS')
        block.fields(('Issues', len(analyzer_issues)),
                     ('External runs', external_runs),
                     ('External skips', external_skips),
                     indent=2)
        block.blank()
        block.section('OUTPUT')
        block.fields(('Report', report_path), ('Logs', logs_path), indent=2)
        block.blank()
        block.section('PENTESTER DASHBOARD')
        block.text('Import the generated technologies.json report', indent=2)
        block.text('into Pentester Dashboard to review and manage', indent=2)
        block.text('discovered technologies.', indent=2)
        block.blank()
        block.text('https://github.com/eZer-Net/pentester-dashboard/', indent=2)
        block.blank()
        if error:
            block.error(error)
        else:
            block.success('Report successfully generated')


def offline_har_report(rows) -> None:
    """Final block of the offline HAR import workflow."""
    print_block('OFFLINE HAR REPORT', rows)
