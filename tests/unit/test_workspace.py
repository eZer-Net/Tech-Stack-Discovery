import json
import tempfile
import unittest
from pathlib import Path

from techfingerprint.infrastructure.workspace import create_workspace, initialize_workspace
from techfingerprint.shared.models import AssetRecord, AssetReport


class WorkspaceTests(unittest.TestCase):
    def test_creates_expected_layout(self):
        report = AssetReport(assets=[AssetRecord(1, "example.com", "domain")])
        with tempfile.TemporaryDirectory() as temp_dir:
            paths = create_workspace(Path(temp_dir), report)
            initialize_workspace(paths, raw_input=report.to_dict(), normalized_report=report, source="test")
            self.assertTrue((paths.logs / "commands.jsonl").exists())
            self.assertTrue((paths.artifacts / "javascript").is_dir())
            self.assertTrue((paths.artifacts / "network").is_dir())
            final = json.loads(paths.final_report.read_text(encoding="utf-8"))
            self.assertEqual(final, {"technologies": []})


if __name__ == "__main__":
    unittest.main()
