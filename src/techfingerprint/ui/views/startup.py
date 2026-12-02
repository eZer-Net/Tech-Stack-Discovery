"""Console views of the startup dialogue.

Header, the depth option blocks (PAGE NAVIGATION DEPTH / ARTIFACT DEPTH),
the SCAN CONFIGURATION summary, OBJECT VALIDATION, the prepared notice and
the startup error frame. Option tables render inside frames; the interactive
requests print after the block closes, unframed at column 0 (see
``ui.console.prompt``). The CLI passes structured data plus injected pure
callables (input parsing); all rendering and prompting lives here so a
console redesign never touches the application workflow.
"""
from techfingerprint.ui.components.block import print_block
from techfingerprint.ui.console import ConsoleBlock, format_depth, prompt


def app_header(version: str) -> None:
    """Compact application header (version comes from the package)."""
    print(f"TECH-STACK-DISCOVERY\nArtifact-first Technology Fingerprinting · v{version}")


def _prompt_depth(label, current, parse_depth):
    """One depth request at column 0; Enter keeps the default, invalid
    values get a ✗ feedback line under the answer and repeat the request."""

    def validate(raw):
        if not raw.strip():
            return True, current
        try:
            return True, parse_depth(raw)
        except ValueError as exc:
            return False, str(exc)

    return prompt(f'{label} (default: {format_depth(current)})', validate=validate)


def scan_configuration(policy, ask_depth: bool, ask_artifact_depth: bool, parse_depth):
    """Depth configuration: each option table renders as its own framed
    block and the request itself prints after the block closes. A closing
    ``SCAN CONFIGURATION`` block echoes the values and carries the
    unlimited-depth warnings and the acceptance line.

    ``ask_depth`` / ``ask_artifact_depth`` select prompting vs. keeping the
    configured value; ``parse_depth`` is the injected CLI depth parser.
    Returns ``(max_depth, max_artifact_depth)`` for the caller's policy
    update (the current policy values when not asked).
    """
    max_depth = policy.max_depth
    max_artifact_depth = policy.max_artifact_depth
    with ConsoleBlock('PAGE NAVIGATION DEPTH') as block:
        block.fields(('0', 'Initial page and its static files'),
                     ('1–N', 'Follow page navigation'),
                     ('unlimited', 'No page-depth limit'))
    if ask_depth:
        max_depth = _prompt_depth('Page depth', policy.max_depth, parse_depth)
    with ConsoleBlock('ARTIFACT DEPTH') as block:
        block.fields(('0', 'Pages only, no artifact collection'),
                     ('1', 'Direct page dependencies'),
                     ('2–50', 'Follow artifact dependency chains'),
                     ('unlimited', 'Until no new artifacts are found, subject to existing budgets and URL deduplication'))
    if ask_artifact_depth:
        max_artifact_depth = _prompt_depth('Artifact depth', policy.max_artifact_depth, parse_depth)
    with ConsoleBlock('SCAN CONFIGURATION') as block:
        block.fields(('Page depth', format_depth(max_depth)),
                     ('Artifact depth', format_depth(max_artifact_depth)))
        if max_depth == -1:
            block.blank()
            block.warning('No page-depth limit: collection may take a long time; request and storage budgets still apply.')
        if max_artifact_depth == -1:
            block.blank()
            block.warning('No artifact-depth limit: artifact chains are followed until no new artifacts appear; request and storage budgets still apply.')
        block.blank()
        block.success('Configuration accepted')
    return max_depth, max_artifact_depth


def validation_stage(report, policy, source: str, config_path) -> None:
    """``[1/5] OBJECT VALIDATION`` block.

    ``source`` distinguishes manual entry (hides the RECON URL POLICY
    section); ``config_path`` is the resolved collection configuration
    the caller displays.
    """
    with ConsoleBlock('[1/5] OBJECT VALIDATION') as block:
        block.fields(('Assets', len(report.assets)),
                     ('Page depth', format_depth(policy.max_depth)),
                     ('Artifact depth', format_depth(policy.max_artifact_depth)))
        block.blank()
        block.section('SCOPE')
        block.text('Explicit assets and known ports', indent=2)
        block.blank()
        block.section('RESOURCE POLICY')
        block.text('Exact navigation host', indent=2)
        block.text('Linked static dependencies on child hosts', indent=2)
        block.text('Other links observation only', indent=2)
        if any(a.type == 'url' for a in report.assets) and source != 'manual':
            block.blank()
            block.section('RECON URL POLICY')
            block.text('Point inspection and static dependencies', indent=2)
        block.blank()
        block.field('Configuration', config_path)
        block.blank()
        block.success('Validation completed')


def validation_issues(issues) -> None:
    """``INPUT VALIDATION`` block for rejected input rows."""
    print_block('INPUT VALIDATION', issues)


def prepared(workspace) -> None:
    """``PREPARED`` notice with the run folder."""
    print_block('PREPARED', [str(workspace.root)])


def startup_error(message: str) -> None:
    """``ERROR`` frame for startup failures."""
    with ConsoleBlock('ERROR') as block:
        block.error(message)
