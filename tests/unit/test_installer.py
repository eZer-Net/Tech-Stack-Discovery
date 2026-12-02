import tempfile
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from techfingerprint.infrastructure.tools.installer import ToolInstaller
from techfingerprint.infrastructure.tools.installers.common import InstallerKit


class InstallerTests(unittest.TestCase):
    def test_selects_linux_asset_for_architecture(self):
        assets = [
            {"name": "tool_1.0_windows_amd64.zip"},
            {"name": "tool_1.0_linux_amd64.zip"},
            {"name": "tool_1.0_linux_checksums.txt"},
        ]
        with tempfile.TemporaryDirectory() as temp_dir:
            kit = InstallerKit(Path(temp_dir))
            with patch("platform.machine", return_value="x86_64"), patch("platform.system", return_value="Linux"):
                selected = kit.select_release_asset(assets, None)
        self.assertEqual(selected["name"], "tool_1.0_linux_amd64.zip")

    def test_writes_executable_wrapper(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            kit = InstallerKit(Path(temp_dir))
            wrapper = kit.write_wrapper("demo", ["/bin/echo", '"$@"'], raw_tail=True)
            self.assertTrue(wrapper.exists())
            self.assertTrue(wrapper.stat().st_mode & 0o111)
            self.assertEqual(subprocess.check_output([str(wrapper), "hello world"], text=True).strip(), "hello world")


if __name__ == "__main__":
    unittest.main()
