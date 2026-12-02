"""Golden fixture test: the full pipeline against the pre-refactor contract.

The golden files were produced by the pre-refactoring monolith; this test
re-runs the same scripted scan through the current modular pipeline and
requires functional outputs to be identical (volatile timestamps and the
timestamped scan folder normalized) and the console to match under the
same normalization.
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'fixtures'))

import compare  # noqa: E402  (tests/fixtures/compare.py)
from fixture_scan import run  # noqa: E402  (tests/fixtures/fixture_scan.py)

GOLDEN = Path(__file__).resolve().parents[1] / 'fixtures' / 'golden'


class GoldenFixture(unittest.TestCase):

    def test_scan_matches_pre_refactor_contract(self):
        with tempfile.TemporaryDirectory(prefix='golden-fixture-') as tmp:
            actual = Path(tmp) / 'actual'
            run(actual, Path(tmp) / 'workspace')
            problems = compare.compare(GOLDEN, actual)
        self.assertEqual(problems, [])
