"""End-to-end cwd-independence regression: the CLI works from any directory.

The launcher contract (README, Dockerfile) is ``./tech-stack-discovery`` from
the checkout, but operators also run ``python -m techfingerprint`` with an
arbitrary working directory. Resource discovery must not depend on ``cwd``.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / 'src'


class CwdIndependence(unittest.TestCase):

    def _run(self, *args):
        env = dict(os.environ)
        env['PYTHONPATH'] = str(SRC)
        env.pop('TECH_STACK_DISCOVERY_HOME', None)
        with tempfile.TemporaryDirectory(prefix='cwd-run-') as tmp:
            proc = subprocess.run([sys.executable, '-m', 'techfingerprint', *args],
                                  cwd=tmp, env=env, capture_output=True, text=True, timeout=120)
        return proc

    def test_version_from_foreign_cwd(self):
        proc = self._run('--version')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('1.0.0', proc.stdout)

    def test_tool_check_finds_resources_from_foreign_cwd(self):
        proc = self._run('--check-tools')
        combined = proc.stdout + proc.stderr
        self.assertNotIn('resources not found', combined)
        self.assertIn('TOOLS CHECK', combined)
        # Exit code depends on locally installed tools; the resources frame
        # and the absence of the discovery failure are the contract here.
        self.assertIn(proc.returncode, (0, 2))
