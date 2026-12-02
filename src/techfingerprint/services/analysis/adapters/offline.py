"""Offline scanner orchestration: staging, job execution and event rows.

The adapter owns the analyzer-events.jsonl contract rows (missing / skipped /
completed / failed). Each supported external tool is a ``ToolAdapter``
object (``RetireToolAdapter``, ``SyftToolAdapter``) implementing the
registration contract:

- ``name`` — journal/display name and output file stem;
- ``executable(tools)`` — resolved binary path (``tools`` map first,
  ``PATH`` fallback);
- ``eligible(staged)`` — whether the staged bundle holds artifacts this
  tool applies to;
- ``staged_path(staged)`` — the staging directory to scan;
- ``skip_reason`` — journal reason when nothing is eligible;
- ``prepare_args(exe, path, output)`` — command line shaping;
- ``parse(data, staged, endpoint, emit)`` — result rows into evidence.

New tools register via ``OfflineToolAdapter.register`` — the generic job
loop never names a specific scanner.
"""
import json
import shutil
from collections import namedtuple
from pathlib import Path

from techfingerprint.infrastructure.events import EventWriter
from techfingerprint.services.analysis.adapters import retire, staging, syft

StagedBundle = namedtuple('StagedBundle', 'js pkg js_ids packages package_ids')


class RetireToolAdapter:
    """Retire.js over staged JavaScript artifacts."""

    name = 'retire'
    skip_reason = 'no eligible JavaScript artifacts'

    def executable(self, tools):
        return tools.get('retire') or shutil.which('retire')

    def eligible(self, staged) -> bool:
        return bool(staged.js_ids)

    def staged_path(self, staged):
        return staged.js

    def prepare_args(self, exe, path, output):
        return retire.prepare_args(exe, path, output)

    def parse(self, data, staged, endpoint, emit):
        retire.parse(data, staged.js_ids, endpoint, emit)


class SyftToolAdapter:
    """Syft over staged package manifests."""

    name = 'syft'
    skip_reason = 'no eligible package manifests'

    def executable(self, tools):
        return tools.get('syft') or shutil.which('syft')

    def eligible(self, staged) -> bool:
        return bool(staged.packages)

    def staged_path(self, staged):
        return staged.pkg

    def prepare_args(self, exe, path, output):
        return syft.prepare_args(exe, path, output)

    def parse(self, data, staged, endpoint, emit):
        syft.parse(data, staged.package_ids, endpoint, emit)


class OfflineToolAdapter:

    def __init__(self, policy, runner, logs, tools, adapters=None):
        self.policy = policy
        self.runner = runner
        self.logs = logs
        self.tools = tools
        self.events = EventWriter(self.logs)
        self.adapters = [RetireToolAdapter(), SyftToolAdapter()] if adapters is None else list(adapters)

    def register(self, adapter) -> None:
        """Append a ``ToolAdapter`` to the offline job list."""
        self.adapters.append(adapter)

    def analyze(self, endpoint, items, emit):
        import tempfile
        from hashlib import sha256
        key = sha256(endpoint.key.encode()).hexdigest()[:12]
        folder = self.logs / 'scanners' / key
        folder.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='artifact-analysis-', dir=folder) as tmp:
            root = Path(tmp)
            js, pkg, js_ids, packages, package_ids = staging.stage_artifacts(root, items)
            staged = StagedBundle(js, pkg, js_ids, packages, package_ids)
            jobs = []
            for adapter in self.adapters:
                exe = adapter.executable(self.tools)
                if adapter.eligible(staged) and exe:
                    jobs.append((adapter, exe))
                elif adapter.eligible(staged):
                    self.events.analyzer({'tool': adapter.name, 'status': 'missing', 'service': endpoint.key})
                else:
                    self.events.analyzer({'tool': adapter.name, 'status': 'skipped', 'reason': adapter.skip_reason, 'service': endpoint.key})
            for adapter, exe in jobs:
                path = adapter.staged_path(staged)
                output = folder / (adapter.name + '.json')
                args = adapter.prepare_args(exe, path, output)
                result = self.runner.run(args, stdout_path=folder / (adapter.name + '.stdout.log'), stderr_path=folder / (adapter.name + '.stderr.log'), timeout=self.policy.command_timeout)
                self.events.analyzer({'tool': adapter.name, 'status': 'completed' if result.returncode == 0 else 'failed', 'service': endpoint.key})
                try:
                    data = json.loads(output.read_text())
                except (OSError, ValueError):
                    continue
                adapter.parse(data, staged, endpoint, emit)
