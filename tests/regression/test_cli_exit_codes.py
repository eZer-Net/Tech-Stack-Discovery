"""CLI exit-code regressions.

Configuration and input failures exit ``2`` (never a traceback); the
error is reported in the ERROR frame. These codes are part of the pinned
launcher contract (``tech-stack-discovery``, Docker health checks).
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PYTHON = ROOT / '.venv' / 'bin' / 'python'
SRC = ROOT / 'src'


def run_cli(*args):
    env = {'PATH': '/usr/bin:/bin', 'PYTHONPATH': str(SRC)}
    env.update({k: v for k, v in __import__('os').environ.items() if k in ('HOME', 'TECH_STACK_DISCOVERY_PYTHON')})
    with tempfile.TemporaryDirectory(prefix='cli-exit-') as tmp:
        proc = subprocess.run([str(PYTHON), '-m', 'techfingerprint', *args],
                              cwd=tmp, env=env, capture_output=True, text=True, timeout=120)
    return proc


class ExitCodes(unittest.TestCase):

    def test_version_exits_zero(self):
        self.assertEqual(run_cli('--version').returncode, 0)

    def test_missing_input_exits_two(self):
        proc = run_cli('--non-interactive', '--skip-tool-check')
        self.assertEqual(proc.returncode, 2)
        self.assertIn('Specify --input, --asset or --har', proc.stdout)
        self.assertNotIn('Traceback', proc.stderr)

    def test_har_without_origin_exits_two(self):
        proc = run_cli('--har', 'capture.har', '--non-interactive', '--skip-tool-check')
        self.assertEqual(proc.returncode, 2)
        self.assertIn('--har and --har-origin must be supplied together', proc.stdout)

    def test_path_catalog_without_har_exits_two(self):
        proc = run_cli('--path-catalog', 'paths.txt', '--non-interactive', '--skip-tool-check')
        self.assertEqual(proc.returncode, 2)
        self.assertIn('--path-catalog is only available for offline HAR analysis', proc.stdout)

    def test_bad_depth_exits_two(self):
        proc = run_cli('--asset', '127.0.0.1', '--depth', 'abc', '--non-interactive', '--skip-tool-check')
        self.assertEqual(proc.returncode, 2)
        self.assertIn('Depth must be a non-negative integer or unlimited', proc.stdout)
        self.assertNotIn('Traceback', proc.stderr)

    def test_missing_input_file_exits_two(self):
        proc = run_cli('--input', 'no-such-recon.json', '--non-interactive', '--skip-tool-check')
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn('Traceback', proc.stderr)

    def test_recon_without_valid_assets_exits_two(self):
        with tempfile.TemporaryDirectory(prefix='recon-') as tmp:
            recon = Path(tmp) / 'recon.json'
            recon.write_text(json.dumps({'assets': []}))
            proc = run_cli('--input', str(recon), '--non-interactive', '--skip-tool-check')
        self.assertEqual(proc.returncode, 2)
        self.assertIn('No valid assets', proc.stdout)
