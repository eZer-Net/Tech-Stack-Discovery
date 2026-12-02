#!/usr/bin/env python3
"""Regenerate PROJECT_MANIFEST.json — the release file inventory.

Writes one row per release file (size, sha256) so a release archive can be
verified offline. Scope: the repository tree excluding VCS/environment
directories, caches, generated scan results, runtime tool binaries and the
manifest itself. Version is read from the package source of truth
(``src/techfingerprint/__init__.py``); the verification block is maintained
by hand because it records release-time facts (which suite ran where).

Usage: python tools/generate_manifest.py
"""
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'PROJECT_MANIFEST.json'

EXCLUDE_DIRS = {'.git', '.venv', 'venv', '__pycache__', '.pytest_cache', '.mypy_cache',
                '.agents', '.aws', '.codex', '.idea', '.vscode',
                'build', 'dist', 'node_modules', 'result'}
KEEP_DOT_KEEP = {Path('Results') / '.gitkeep', Path('bin') / '.gitkeep'}
EXCLUDE_FILES = {MANIFEST.relative_to(ROOT)}


def version_of_package() -> str:
    init = (ROOT / 'src' / 'techfingerprint' / '__init__.py').read_text()
    match = re.search(r"__version__\s*=\s*['\"]([^'\"]+)['\"]", init)
    if not match:
        raise SystemExit('cannot read version from src/techfingerprint/__init__.py')
    return match.group(1)


def collect():
    rows = []
    for path in sorted(_release_files(ROOT)):
        rel = path.relative_to(ROOT)
        data = path.read_bytes()
        rows.append({'path': rel.as_posix(), 'size': len(data),
                     'sha256': hashlib.sha256(data).hexdigest()})
    return rows


def _release_files(directory):
    for path in directory.iterdir():
        rel = path.relative_to(ROOT)
        if path.is_symlink() or path.name in EXCLUDE_DIRS or path.name.endswith('.egg-info'):
            continue
        if rel.parts[0] in ('Results', 'bin'):
            if rel.parent == Path('.') and path.is_dir():
                yield from _release_files(path)
            elif rel in KEEP_DOT_KEEP and path.is_file():
                yield path
            continue
        if path.is_dir():
            yield from _release_files(path)
        elif path.is_file() and rel not in EXCLUDE_FILES and path.name != '.DS_Store' and path.suffix != '.pyc':
            yield path


def main() -> int:
    manifest = json.loads(MANIFEST.read_text())
    manifest['version'] = version_of_package()
    manifest['files'] = collect()
    MANIFEST.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + '\n')
    print(f'{MANIFEST.name}: {len(manifest["files"])} files, version {manifest["version"]}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
