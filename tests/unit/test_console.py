import io
import os
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from techfingerprint.shared.models import ToolStatus
from techfingerprint.ui.views.collection import print_resource
from techfingerprint.ui.components.status import print_tool_cards


class ConsoleOutputTests(unittest.TestCase):
    def test_tool_status_uses_green_and_red_when_color_is_forced(self):
        output = io.StringIO()
        statuses = [
            ToolStatus("Found", "found", "system", "/usr/bin/found", "1.0"),
            ToolStatus("Missing", "missing", "missing"),
        ]
        env = {"FORCE_COLOR": "1", "COLORTERM": ""}
        with patch.dict(os.environ, env, clear=False), redirect_stdout(output):
            print_tool_cards(statuses, {"Found": "ok", "Missing": "no"})
        value = output.getvalue()
        self.assertIn("\033[32m✓\033[0m Found", value)
        self.assertIn("\033[31m✗\033[0m Missing", value)
        self.assertIn("Path : /usr/bin/found (found in system)", value)

    def test_truecolor_palette_when_terminal_advertises_it(self):
        output = io.StringIO()
        statuses = [ToolStatus("Found", "found", "system", "/usr/bin/found", "1.0")]
        env = {"FORCE_COLOR": "1", "COLORTERM": "truecolor"}
        with patch.dict(os.environ, env, clear=False), redirect_stdout(output):
            print_tool_cards(statuses, {"Found": "ok"})
        self.assertIn("\033[38;2;134;217;147m✓\033[0m", output.getvalue())

    def test_no_color_keeps_structure_readable(self):
        output = io.StringIO()
        statuses = [ToolStatus("Found", "found", "system", "/usr/bin/found", "1.0")]
        with patch.dict(os.environ, {"NO_COLOR": "1"}, clear=False), redirect_stdout(output):
            print_tool_cards(statuses, {"Found": "ok"})
        value = output.getvalue()
        self.assertNotIn("\033[", value)
        self.assertIn("┌─[ TOOLS CHECK ]", value)
        self.assertIn("✓ Found", value)


class ResourcePrintContract(unittest.TestCase):
    """Console output is navigation only: pages with their depth, HTTP result
    and reference statistics grouped by decision; media/static fetches and
    TLS wire metadata stay silent."""

    def test_media_without_note_is_silent(self):
        output = io.StringIO()
        with redirect_stdout(output):
            print_resource('https://host/logo.png', 0, 200,
                           [('other', 'https://host/logo.png'), ('tls', 'https://host/logo.png')], [],
                           page=False)
        self.assertEqual(output.getvalue(), '')

    def test_media_with_note_prints_the_note_only(self):
        output = io.StringIO()
        with redirect_stdout(output):
            print_resource('https://host/logo.png', 0, 200,
                           [('other', 'https://host/logo.png')], [],
                           'HTTP 200: path probe hit', page=False)
        text = output.getvalue()
        self.assertIn('✓ Path probe hit', text)
        self.assertIn('HTTP  : 200 OK', text)
        self.assertNotIn('[saved]', text)
        self.assertNotIn('No references found', text)

    def test_page_shows_depth_and_reference_statistics(self):
        output = io.StringIO()
        with redirect_stdout(output):
            print_resource('https://host/', 1, 200,
                           [('html', 'https://host/'), ('tls', 'https://host/')],
                           [('a', 'https://host/shop/', 'queued', 2),
                            ('js', 'https://cdn.test/x.js', 'outside-origin', 2)],
                           max_depth=3)
        text = output.getvalue()
        self.assertIn('Depth : 1 / 3', text)
        self.assertIn('HTTP  : 200 OK', text)
        self.assertIn('REFERENCES', text)
        self.assertIn('Found        : 2', text)
        self.assertIn('Queued       : 1', text)
        self.assertIn('Out of scope : 1', text)
        self.assertIn('+ https://host/shop/', text)
        self.assertIn('Full references: references.jsonl', text)
        self.assertNotIn('- tls:', text)
        self.assertNotIn('- html: https://host/ [saved]', text)

    def test_queued_dependencies_render_as_file_types(self):
        output = io.StringIO()
        with redirect_stdout(output):
            print_resource('https://host/', 0, 200, [],
                           [('js', 'https://host/assets/index-AbC.js', 'queued', 0),
                            ('css', 'https://host/assets/style.css', 'queued', 0)])
        text = output.getvalue()
        self.assertIn('QUEUED DEPENDENCIES', text)
        self.assertIn('+ JavaScript : index-AbC.js', text)
        self.assertIn('+ CSS : style.css', text)
        self.assertNotIn('QUEUED NAVIGATION', text)

    def test_long_dependency_lists_render_as_counts(self):
        references = [(f'js', f'https://host/assets/bundle-{i}.js', 'queued', 0) for i in range(9)]
        output = io.StringIO()
        with redirect_stdout(output):
            print_resource('https://host/', 0, 200, [], references)
        text = output.getvalue()
        self.assertIn('JavaScript : 9', text)
        self.assertNotIn('bundle-0.js', text)

    def test_txt_page_prints_its_block(self):
        output = io.StringIO()
        with redirect_stdout(output):
            print_resource('https://host/notes.txt', 2, 200,
                           [('text', 'https://host/notes.txt')], [])
        self.assertIn('Depth : 2', output.getvalue())

    def test_redirect_hop_prints_the_redirect_section(self):
        output = io.StringIO()
        with redirect_stdout(output):
            print_resource('https://host/', 0, 307, [('html', 'https://host/')], [],
                           'Redirect: https://host/next [followed]', expanded=False,
                           redirect_target='https://host/next', redirect_action='followed')
        text = output.getvalue()
        self.assertIn('HTTP  : 307 Temporary Redirect', text)
        self.assertIn('REDIRECT', text)
        self.assertIn('From : https://host/', text)
        self.assertIn('To   : https://host/next [followed]', text)
        self.assertNotIn('Redirect: https://host/next [followed]', text)
        self.assertNotIn('No references found', text)
        self.assertNotIn('Reference expansion skipped', text)

    def test_unlimited_depth_uses_the_word_not_a_number(self):
        output = io.StringIO()
        with redirect_stdout(output):
            print_resource('https://host/x', 2, 200, [], [], max_depth=-1)
        self.assertIn('Depth : 2 / unlimited', output.getvalue())


if __name__ == "__main__":
    unittest.main()
