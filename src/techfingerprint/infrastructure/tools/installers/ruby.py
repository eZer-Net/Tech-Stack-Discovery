"""Ruby gem installations (bundled gems and gem-home based)."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

from techfingerprint.infrastructure.tools.catalog import ToolSpec
from techfingerprint.infrastructure.tools.installers.common import InstallerKit
from techfingerprint.shared.errors import ToolInstallationError


def install_gem(kit: InstallerKit, spec: ToolSpec) -> Path:
    gem = shutil.which("gem")
    ruby = shutil.which("ruby")
    if not gem or not ruby:
        raise ToolInstallationError("ruby and gem not found. Install Ruby, ruby-dev and build-essential.")
    minimum = spec.installer.get("minRubyVersion")
    if minimum:
        completed = subprocess.run([ruby, "-e", "print RUBY_VERSION"], capture_output=True, text=True, check=False)
        current = completed.stdout.strip()
        if not current or InstallerKit.version_tuple(current) < InstallerKit.version_tuple(str(minimum)):
            raise ToolInstallationError(
                f"{spec.name} requires Ruby >= {minimum}; found {current or 'unknown'}."
            )
    missing_commands = [name for name in spec.installer.get("requiredCommands", []) if not shutil.which(name)]
    if missing_commands:
        raise ToolInstallationError(
            "Missing Ruby gem build dependencies: " + ", ".join(missing_commands) + "."
        )
    gem_home = kit.local_bin / "gems" / spec.command
    kit.run(
        [ruby, gem, "install", "--no-document", "--install-dir", str(gem_home), spec.installer["gem"]],
        env={**os.environ, "GEM_HOME": str(gem_home), "GEM_PATH": str(gem_home)},
        timeout=2400,
    )
    entry = gem_home / "bin" / spec.installer.get("entrypoint", spec.command)
    if not entry.exists():
        raise ToolInstallationError(f"Ruby gem did not create entrypoint {entry}.")
    return kit.write_wrapper(
        spec.command,
        [ruby, str(entry), '"$@"'],
        env={"GEM_HOME": str(gem_home), "GEM_PATH": str(gem_home), "PATH": str(Path(ruby).parent) + os.pathsep + os.environ.get("PATH", "")},
        raw_tail=True,
    )


def install_source(kit: InstallerKit, spec: ToolSpec) -> Path:
    ruby = shutil.which("ruby")
    if not ruby:
        raise ToolInstallationError("Ruby required to run this tool was not found.")
    source_dir = kit.download_source(spec.installer["repo"], spec.command)
    entry = source_dir / spec.installer["entrypoint"]
    if not entry.exists():
        raise ToolInstallationError(f"Entry {entry.name} not found in source.")
    bundle = shutil.which("bundle")
    if not bundle:
        raise ToolInstallationError("Bundler is required; run ./install.sh first.")
    gemfile = source_dir / "Gemfile"
    if spec.command == "whatweb":
        prepare_whatweb_gemfile(gemfile)
    env = {"BUNDLE_GEMFILE": str(gemfile),
           "BUNDLE_PATH": str(kit.local_bin / "gems" / spec.command),
           "BUNDLE_WITHOUT": "test:development",
           "BUNDLE_APP_CONFIG": str(source_dir / ".bundle")}
    kit.run([ruby, bundle, "install"], env={**os.environ, **env}, cwd=source_dir, timeout=2400)
    return kit.write_wrapper(spec.command, [ruby, bundle, "exec", ruby, str(entry)], env=env)


def prepare_whatweb_gemfile(gemfile: Path) -> None:
    # Ruby 3.4 promotes these stdlib dependencies to bundled gems.
    # Bundler only exposes gems declared in the active Gemfile/lockfile.
    content = gemfile.read_text(encoding="utf-8")
    missing = [name for name in ("getoptlong", "resolv-replace")
               if not re.search(r"(?m)^\s*gem\s*\(?\s*['\"]" + re.escape(name) + r"['\"]", content)]
    if missing:
        gemfile.write_text(content.rstrip() + "\n\n# Local Ruby stdlib compatibility dependencies\n"
                           + "".join(f"gem '{name}'\n" for name in missing), encoding="utf-8")
