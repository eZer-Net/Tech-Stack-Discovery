import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from techfingerprint.infrastructure.tools.catalog import ToolSpec
from techfingerprint.infrastructure.tools.resolver import ToolResolver


class ResolverTests(unittest.TestCase):
    def test_prefers_system_path(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            system_dir = Path(temp_dir) / "system"
            local_dir = Path(temp_dir) / "local"
            system_dir.mkdir()
            local_dir.mkdir()
            executable = system_dir / "demo-tool"
            executable.write_text("#!/bin/sh\necho 'demo tool version 1.0.0'\n", encoding="utf-8")
            executable.chmod(0o755)
            local = local_dir / "demo-tool"
            local.write_text("#!/bin/sh\necho 'demo tool version 2.0.0'\n", encoding="utf-8")
            local.chmod(0o755)
            spec = ToolSpec(
                name="Demo",
                command="demo-tool",
                description="",
                category="test",
                optional=False,
                version_args=("--version",),
                expected_tokens=("demo tool",),
                installer={},
            )
            with patch.dict(os.environ, {"PATH": str(system_dir)}):
                status = ToolResolver(local_dir).resolve(spec)
            self.assertEqual(status.status, "system")
            self.assertEqual(status.path, str(executable))

    def test_rejects_same_name_wrong_tool(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            system_dir = Path(temp_dir) / "system"
            local_dir = Path(temp_dir) / "local"
            system_dir.mkdir()
            local_dir.mkdir()
            executable = system_dir / "httpx"
            executable.write_text("#!/bin/sh\necho 'Usage: httpx [OPTIONS] URL'\n", encoding="utf-8")
            executable.chmod(0o755)
            spec = ToolSpec(
                name="HTTPX",
                command="httpx",
                description="",
                category="test",
                optional=False,
                version_args=("-version",),
                expected_tokens=("projectdiscovery", "current version"),
                installer={},
            )
            with patch.dict(os.environ, {"PATH": str(system_dir)}):
                status = ToolResolver(local_dir).resolve(spec)
            self.assertEqual(status.status, "missing")


if __name__ == "__main__":
    unittest.main()


class ResolverFailureOutputTests(unittest.TestCase):
    def test_rejects_traceback_even_when_expected_token_is_present(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            local_dir = Path(temp_dir) / "local"
            local_dir.mkdir()
            executable = local_dir / "droopescan"
            executable.write_text(
                "#!/bin/sh\necho 'Traceback (most recent call last):'\necho 'droopescan scan'\n",
                encoding="utf-8",
            )
            executable.chmod(0o755)
            spec = ToolSpec(
                name="Droopescan",
                command="droopescan",
                description="",
                category="test",
                optional=True,
                version_args=("--help",),
                expected_tokens=("droopescan", "scan"),
                installer={},
            )
            with patch.dict(os.environ, {"PATH": ""}):
                status = ToolResolver(local_dir).resolve(spec)
            self.assertEqual(status.status, "failed")
            self.assertIn("traceback", (status.message or "").lower())
