"""Resource-root discovery must not depend on the working directory.

The regression: ``paths.py`` once counted fixed parent levels from its own
file, so moving the module inside the package made resource discovery fall
back to ``Path.cwd()`` and the CLI failed with code 2 when started from any
other directory.
"""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from techfingerprint.infrastructure.configuration import paths


REPO_ROOT = Path(__file__).resolve().parents[2]


class FindResources(unittest.TestCase):

    def test_walks_up_from_arbitrary_depth(self):
        with tempfile.TemporaryDirectory(prefix='paths-') as tmp:
            root = Path(tmp) / 'a' / 'b' / 'c'
            (root / 'config').mkdir(parents=True)
            (root / 'config' / 'tools.json').write_text('{}')
            deep = root / 'src' / 'pkg' / 'sub' / 'deeper'
            deep.mkdir(parents=True)
            self.assertEqual(paths._find_resources(deep), root)

    def test_missing_marker_returns_none(self):
        with tempfile.TemporaryDirectory(prefix='paths-') as tmp:
            self.assertIsNone(paths._find_resources(Path(tmp)))


class ProjectRoot(unittest.TestCase):

    def setUp(self):
        self._old_cwd = os.getcwd()
        self._old_env = os.environ.pop('TECH_STACK_DISCOVERY_HOME', None)

    def tearDown(self):
        os.chdir(self._old_cwd)
        if self._old_env is not None:
            os.environ['TECH_STACK_DISCOVERY_HOME'] = self._old_env
        else:
            os.environ.pop('TECH_STACK_DISCOVERY_HOME', None)

    def test_independent_of_working_directory(self):
        """From any cwd the checkout root is found via the module location."""
        with tempfile.TemporaryDirectory(prefix='cwd-') as tmp:
            os.chdir(tmp)
            self.assertEqual(paths.project_root(), REPO_ROOT)
            self.assertEqual(paths.resource_root(), REPO_ROOT)
            self.assertEqual(paths.config_dir(), REPO_ROOT / 'config')

    def test_environment_override_wins(self):
        with tempfile.TemporaryDirectory(prefix='home-') as tmp:
            home = Path(tmp) / 'custom'
            (home / 'config').mkdir(parents=True)
            (home / 'config' / 'tools.json').write_text('{}')
            with patch.dict(os.environ, {'TECH_STACK_DISCOVERY_HOME': str(home)}):
                self.assertEqual(paths.project_root(), home.resolve())

    def test_missing_resources_raise(self):
        with patch.object(paths, '_source_root', return_value=None), \
                tempfile.TemporaryDirectory(prefix='bare-') as tmp:
            os.chdir(tmp)
            with self.assertRaises(FileNotFoundError):
                paths.resource_root()
