"""Console UI contract tests: the unified block style (4-space frame indent,
2-space content pad, breathing rules), out-of-frame interactive requests,
frame consistency, colors and long-value handling.

Functional behavior (scope, depth semantics, redirects, JSON reports) is
covered by the regression suites; here the display contract itself is the
subject, per the UI scenario table.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from techfingerprint.app.cli import parse_depth
from techfingerprint.ui.views.startup import _prompt_depth
from techfingerprint.services.input import load_raw_report, parse_manual_assets, validate_report
from techfingerprint.ui.views.asset_input import collect_input
from techfingerprint.ui.console import ConsoleBlock
from techfingerprint.ui.views.collection import print_resource

INPUT_ARGS = (load_raw_report, validate_report, parse_manual_assets)


def capture(fn, *args, **kwargs):
    output = StringIO()
    with redirect_stdout(output):
        result = fn(*args, **kwargs)
    return result, output.getvalue()


class FrameContract(unittest.TestCase):
    """Every block opens with an indented `┌─[ … ]`, every content line
    carries the `│` rule, the block closes with `└─`, and content sits
    between bare `│` breathing lines."""

    def parse(self, text: str) -> list[list[str]]:
        blocks, current = [], None
        for line in text.splitlines():
            if line.startswith('    ┌─[ ') and line.endswith(' ]'):
                self.assertIsNone(current, f'nested block start: {line!r}')
                current = [line]
            elif current is not None:
                if line == '    └─':
                    blocks.append(current)
                    current = None
                else:
                    self.assertTrue(line.startswith('    │'),
                                    f'content outside frame: {line!r}')
                    current.append(line)
        self.assertIsNone(current, 'unclosed block')
        return blocks

    def test_block_start_text_end_uniform(self):
        _, text = capture(lambda: (lambda b: (b.start(), b.text('Value'), b.field('Name', 'x'), b.end()))(ConsoleBlock('T')))
        blocks = self.parse(text)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0][0], '    ┌─[ T ]')
        self.assertEqual(blocks[0][1], '    │')          # breathing line after the title
        self.assertIn('    │  Value', blocks[0])         # 2-space content pad
        self.assertIn('    │  Name : x', blocks[0])
        self.assertEqual(blocks[0][-1], '    │')         # breathing line before the close

    def test_full_scan_blocks_are_uniform(self):
        from tests.integration.test_unified import local_http
        from techfingerprint.cli import main
        from dataclasses import asdict, replace
        from techfingerprint.infrastructure.configuration.settings import CollectionPolicy
        policy = replace(CollectionPolicy(), pause_seconds=0, read_timeout=2,
                         connect_timeout=2, offline_tools=False, websocket_read_timeout=1)

        def reply(p, h):
            if p == '/':
                return 200, [('Content-Type', 'text/html')], (
                    b'<a href="/shop/">shop</a><script src="/app.js"></script>')
            if p == '/shop/':
                return 200, [('Content-Type', 'text/html')], b'<p>shop</p>'
            if p == '/app.js':
                return 200, [('Content-Type', 'application/javascript')], b'/* plain */'
            return 404, [], b''

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / 'settings.json'
            cfg.write_text(json.dumps(asdict(policy)))
            with local_http(reply) as (url, seen), redirect_stdout(StringIO()) as output:
                code = main(['--asset', url, '--config', str(cfg),
                             '--results-dir', str(root / 'results'),
                             '--skip-tool-check', '--non-interactive'])
            self.assertEqual(code, 0)
            blocks = self.parse(output.getvalue())
            self.assertGreater(len(blocks), 5)
            titles = [block[0] for block in blocks]
            self.assertTrue(any('[1/5] OBJECT VALIDATION' in t for t in titles))
            self.assertTrue(any('[5/5] REPORT GENERATION' in t for t in titles))


class AssetSourceInput(unittest.TestCase):
    """Option tables render inside their blocks; the interactive requests
    print after the block closes — unframed, at column 0, with the answer
    on the next line; feedback and retries stay attached to the answers."""

    def test_source_request_after_block(self):
        with patch('builtins.input', side_effect=['2', 'example.test', '']) as fake:
            (report, raw, issues, source), text = capture(collect_input, *INPUT_ARGS)
        self.assertEqual(report.assets[0].value, 'example.test')
        self.assertIn('    │  [1] Recon JSON report', text)
        self.assertIn('    │  [2] Manual assets', text)
        menu_close = text.index('    └─', text.index('    ┌─[ ASSET SOURCE ]'))
        request = text.index('Select source (default: 1) >')
        # The request prints after the menu block closed, unframed.
        self.assertLess(menu_close, request)
        self.assertLess(request, text.index('    ┌─[ TARGET ASSETS ]'))
        # Enter was consumed once for the menu; the asset lines follow.
        self.assertEqual(fake.call_count, 3)

    def test_enter_defaults_to_recon_json(self):
        recon = Path(tempfile.mkdtemp()) / 'recon.json'
        recon.write_text(json.dumps({'assets': [{'id': 1, 'type': 'domain', 'value': 'example.com'}]}))
        self.addCleanup(lambda: recon.unlink(missing_ok=True))
        with patch('builtins.input', side_effect=['', str(recon)]):
            (report, raw, issues, source), text = capture(collect_input, *INPUT_ARGS)
        self.assertEqual(Path(source), recon.resolve())
        self.assertIsNotNone(report)
        self.assertIn('✓ Report loaded successfully', text)

    def test_invalid_selection_repeats_request(self):
        with patch('builtins.input', side_effect=['7', '2', 'example.test', '']):
            (report, raw, issues, source), text = capture(collect_input, *INPUT_ARGS)
        self.assertIn('✗ Invalid selection. Enter 1 or 2.', text)
        self.assertEqual(text.count('Select source (default: 1) >'), 2)
        first = text.index('Select source (default: 1) >')
        error = text.index('✗ Invalid selection. Enter 1 or 2.')
        second = text.index('Select source (default: 1) >', first + 1)
        self.assertLess(first, error)
        self.assertLess(error, second)
        self.assertEqual(report.assets[0].value, 'example.test')

    def test_manual_assets_requests_after_block(self):
        with patch('builtins.input', side_effect=['2', 'example.test', 'api.example.test', '192.0.2.10', '']):
            (report, raw, issues, source), text = capture(collect_input, *INPUT_ARGS)
        self.assertEqual(source, 'manual')
        self.assertEqual([a.value for a in report.assets], ['example.test', 'api.example.test', '192.0.2.10'])
        close = text.index('    └─', text.index('    ┌─[ TARGET ASSETS ]'))
        for marker in ('Asset 01 >', 'Asset 02 >', 'Asset 03 >', 'Asset 04 >',
                       '✓ 3 assets accepted'):
            self.assertIn(marker, text)
            # Requests and their feedback all print after the block closed.
            self.assertLess(close, text.index(marker))
        self.assertIn('    │  Leave an empty line to finish input.', text)

    def test_manual_assets_rejects_empty_input(self):
        with patch('builtins.input', side_effect=['2', '']):
            (report, raw, issues, source), text = capture(collect_input, *INPUT_ARGS)
        self.assertIsNone(report)
        self.assertIn('✗ No assets entered.', text)

    def test_recon_json_missing_then_valid_file(self):
        recon = Path(tempfile.mkdtemp()) / 'recon.json'
        recon.write_text(json.dumps({'assets': [{'id': 1, 'type': 'domain', 'value': 'example.com'}]}))
        self.addCleanup(lambda: recon.unlink(missing_ok=True))
        with patch('builtins.input', side_effect=['1', '/nonexistent/recon.json', str(recon)]):
            (report, raw, issues, source), text = capture(collect_input, *INPUT_ARGS)
        self.assertIn('✗ File not found:', text)
        self.assertEqual(text.count('Report path >'), 2)
        close = text.index('    └─', text.index('    ┌─[ RECON JSON IMPORT ]'))
        self.assertIn('✓ Report loaded successfully', text)
        # The request prints after the block closed, and success only after
        # the report actually loaded: it comes after both requests.
        self.assertGreater(text.index('Report path >'), close)
        self.assertGreater(text.index('✓ Report loaded successfully'), text.index('✗ File not found:'))
        self.assertEqual(report.assets[0].value, 'example.com')


class ScanConfigurationInput(unittest.TestCase):
    """Both depth requests print at column 0 with the answer on the next
    line; invalid input errors and retries stay attached to the answers;
    Enter keeps the default."""

    def test_both_requests_and_error_retry(self):
        with patch('builtins.input', side_effect=['abc', '3', '1']) as fake:
            def run():
                page = _prompt_depth('Page depth', 5, parse_depth)
                artifact = _prompt_depth('Artifact depth', 1, parse_depth)
                return page, artifact
            (page, artifact), text = capture(run)
        self.assertEqual((page, artifact), (3, 1))
        self.assertEqual(fake.call_count, 3)
        self.assertIn('Page depth (default: 5) >', text)
        self.assertIn('Artifact depth (default: 1) >', text)
        self.assertIn('✗ Depth must be a non-negative integer or unlimited', text)
        first = text.index('Page depth (default: 5) >')
        error = text.index('✗ Depth must be a non-negative integer or unlimited')
        second = text.index('Artifact depth (default: 1) >')
        self.assertLess(first, error)
        self.assertLess(error, second)

    def test_enter_keeps_defaults(self):
        with patch('builtins.input', side_effect=['', '']):
            def run():
                page = _prompt_depth('Page depth', 5, parse_depth)
                artifact = _prompt_depth('Artifact depth', 1, parse_depth)
                return page, artifact
            (page, artifact), _ = capture(run)
        self.assertEqual((page, artifact), (5, 1))

    def test_unlimited_word_accepted(self):
        with patch('builtins.input', side_effect=['unlimited', '']):
            page, _ = capture(_prompt_depth, 'Page depth', 5, parse_depth)
        self.assertEqual(page, -1)


class DisplayRules(unittest.TestCase):
    """Reference grouping follows the source decisions; media stays inside
    QUEUED DEPENDENCIES; redirects render display-only; long values keep
    every character."""

    def test_reference_groups_match_source_events(self):
        references = [
            ('a', 'https://h/shop/', 'queued', 1),
            ('a', 'https://h/about', 'queued', 1),
            ('js', 'https://h/app.js', 'queued-dependency', 0),
            ('js', 'https://h/app.js', 'duplicate', 0),
            ('img', 'https://h/logo.png', 'observe-only', 0),
            ('a', 'https://other.test/x', 'outside-origin', 1),
        ]
        _, text = capture(print_resource, 'https://h/', 0, 200, [], references, max_depth=3)
        self.assertIn('    │    Found        : 6', text)
        self.assertIn('    │    Queued       : 3', text)
        self.assertIn('    │    Duplicates   : 1', text)
        self.assertIn('    │    Observe-only : 1', text)
        self.assertIn('    │    Out of scope : 1', text)

    def test_media_renders_as_queued_dependencies_not_blocks(self):
        references = [('js', 'https://h/assets/index-AbC.js', 'queued', 0),
                      ('css', 'https://h/assets/site.css', 'queued', 0)]
        _, text = capture(print_resource, 'https://h/', 0, 200, [], references, max_depth=2)
        self.assertIn('    │  QUEUED DEPENDENCIES', text)
        self.assertIn('    │    + JavaScript : index-AbC.js', text)
        self.assertIn('    │    + CSS : site.css', text)
        self.assertNotIn('    ┌─[ https://h/assets/index-AbC.js ]', text)

    def test_redirect_section_is_display_only(self):
        _, text = capture(print_resource, 'http://h/', 0, 307, [], [],
                          'Redirect: https://h/ [followed]', expanded=False,
                          redirect_target='https://h/', redirect_action='followed')
        self.assertIn('    │  REDIRECT', text)
        self.assertIn('    │    From : http://h/', text)
        self.assertIn('    │    To   : https://h/ [followed]', text)
        self.assertIn('    │  HTTP  : 307 Temporary Redirect', text)
        self.assertNotIn('Redirect: https://h/ [followed]', text)

    def test_unlimited_depth_word(self):
        _, text = capture(print_resource, 'https://h/x', 2, 200, [], [], max_depth=-1)
        self.assertIn('    │  Depth : 2 / unlimited', text)

    def test_long_url_is_never_truncated_or_split(self):
        long_url = 'https://example.test/' + 'segment-' * 30 + 'report.json'
        block = ConsoleBlock('LONG VALUE')

        def run():
            block.start()
            block.field('Report', long_url)
            block.end()

        _, text = capture(run)
        self.assertIn(long_url, text)

    def test_control_characters_in_data_are_sanitized(self):
        _, text = capture(print_resource, 'https://example.test/\x1b[31m', 0, 200, [], [])
        self.assertNotIn('\x1b', text)
        self.assertIn('    ┌─[ https://example.test/?[31m ]', text)


class ColorsAndModes(unittest.TestCase):
    """NO_COLOR keeps the frame readable; truecolor palette is used only
    when the terminal advertises it."""

    def test_no_color_output_has_no_escape_sequences(self):
        statuses_block = ConsoleBlock('TITLES')
        with patch.dict(os.environ, {'NO_COLOR': '1'}, clear=False):
            def run():
                statuses_block.start()
                statuses_block.success('done')
                statuses_block.error('failed')
                statuses_block.end()
            _, text = capture(run)
        self.assertNotIn('\x1b', text)
        self.assertIn('    │  ✓ done', text)
        self.assertIn('    │  ✗ failed', text)
        self.assertIn('    ┌─[ TITLES ]', text)

    def test_forced_truecolor_uses_palette(self):
        from techfingerprint.ui.theme import colorize
        with patch.dict(os.environ, {'FORCE_COLOR': '1', 'COLORTERM': 'truecolor'}, clear=False):
            self.assertEqual(colorize('x', 'cyan'), '\033[38;2;34;184;207mx\033[0m')
        with patch.dict(os.environ, {'FORCE_COLOR': '1', 'COLORTERM': ''}, clear=False):
            self.assertEqual(colorize('x', 'cyan'), '\033[36mx\033[0m')


if __name__ == '__main__':
    unittest.main()
