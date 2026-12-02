from __future__ import annotations

from pathlib import Path
from techfingerprint.ui.console import ConsoleBlock, feedback, prompt
from techfingerprint.shared.models import AssetReport, ValidationIssue


def collect_input(load_json, validate, parse_manual) -> tuple[AssetReport | None, object, list[ValidationIssue], str]:
    """Asset-source menu: the option table renders in the frame, the request
    prints after the block closes, unframed at column 0 (answer on the next
    line). Enter keeps the Recon JSON default (existing semantics).

    The input service callables (``load_raw_report``, ``validate_report``,
    ``parse_manual_assets``) are injected by the CLI: the view renders and
    prompts, it does not import services.
    """
    with ConsoleBlock("ASSET SOURCE") as block:
        block.text('[1] Recon JSON report')
        block.text('Preserve asset IDs, ports and relations.', indent=2, role='gray')
        block.blank()
        block.text('[2] Manual assets')
        block.text('One or more IPs, hostnames or URLs.', indent=2, role='gray')
        block.blank()
        block.field('Default', '1')
    while True:
        raw = prompt('Select source (default: 1)').strip()
        if raw in ('', '1'):
            return _collect_json(load_json, validate)
        if raw == '2':
            return _collect_manual(parse_manual)
        feedback('Invalid selection. Enter 1 or 2.')


def _collect_json(load_json, validate) -> tuple[AssetReport | None, object, list[ValidationIssue], str]:
    """Recon JSON import: the help text renders in the frame; the path
    request prints after the block closes; load errors stay attached to the
    answers; the success line prints only after the report loads."""
    with ConsoleBlock("RECON JSON IMPORT") as block:
        block.text('Provide the path to an existing Recon JSON report.')
    while True:
        raw_path = prompt('Report path').strip().strip('"').strip("'")
        path = Path(raw_path).expanduser().resolve()
        if not path.is_file():
            feedback(f'File not found: {path}')
            continue
        try:
            raw = load_json(path)
        except Exception as exc:
            feedback(f'Could not read JSON: {exc}')
            continue
        report, issues = validate(raw)
        feedback('Report loaded successfully', ok=True)
        return report, raw, issues, str(path)


def _collect_manual(parse_manual) -> tuple[AssetReport | None, object, list[ValidationIssue], str]:
    """Sequential asset input: the help text renders in the TARGET ASSETS
    frame; each asset request prints at column 0 after the block closes; an
    empty answer finishes input and the accepted count reflects actual
    validation."""
    with ConsoleBlock("TARGET ASSETS") as block:
        block.text('Supported types:')
        block.text('IP, domain, subdomain, URL', indent=2, role='gray')
        block.blank()
        block.text('Optional prefixes:')
        block.text('ip:, domain:, subdomain:, url:', indent=2, role='gray')
        block.blank()
        block.text('Leave an empty line to finish input.', role='gray')
    values: list[str] = []
    while True:
        value = prompt(f'Asset {len(values) + 1:02d}').strip()
        if not value:
            break
        values.append(value)
    try:
        report = parse_manual(values)
    except ValueError as exc:
        feedback(exc)
        return None, {"manualAssets": values}, [ValidationIssue("manual", str(exc))], "manual"
    if not report.assets:
        feedback('No assets entered.')
        return None, {"manualAssets": values}, [ValidationIssue("manual", "No assets entered.")], "manual"
    feedback(f"{len(values)} asset{'s' if len(values) != 1 else ''} accepted", ok=True)
    return report, {"manualAssets": values}, [], "manual"
