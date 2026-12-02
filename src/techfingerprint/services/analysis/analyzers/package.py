"""Read declarations and exact lockfile resolutions from package metadata."""

import json
import re
from itertools import islice
from urllib.parse import urlsplit

from techfingerprint.services.analysis.analyzers.base import BaseAnalyzer, SEMVER, category


_MANIFESTS = ('package.json', 'package-lock.json', 'composer.json', 'composer.lock')
_EXACT = re.compile(rf'{SEMVER}|\d+\.\d+(?:[-+][\w.-]+)?')
_NPM_NAME = re.compile(r'(?:@[a-z0-9_.-]+/)?[a-z0-9_][a-z0-9_.-]*', re.I)
_LOCKFILE_SOURCE = 'Package lockfile: '
LOCKFILE_SIGNATURES = {
    'package-lock.json': ('npm', 'https://docs.npmjs.com/files/package-lock.json/',
                          'npm lockfile with a versioned npm package tree'),
    'composer.lock': ('Composer', 'https://getcomposer.org/doc/01-basic-usage.md',
                      'Composer lockfile with content hash and package lists'),
}


def _filename(a):
    return urlsplit(a.url).path.rsplit('/', 1)[-1]


def _declared_version(value):
    if isinstance(value, dict):
        value = value.get('version')
    if isinstance(value, str) and _EXACT.fullmatch(value):
        return value
    return None


def _npm_packages(doc):
    version = doc.get('lockfileVersion')
    if type(version) is not int:
        return None
    if version == 1 and isinstance(doc.get('dependencies'), dict):
        return {}
    if version in (2, 3) and isinstance(doc.get('packages'), dict):
        return doc['packages']
    return None


def _composer_packages(doc):
    digest = doc.get('content-hash')
    return (isinstance(digest, str) and bool(re.fullmatch('[0-9a-f]{32}', digest))
            and isinstance(doc.get('packages'), list) and isinstance(doc.get('packages-dev'), list))


def _npm_direct_resolutions(packages):
    root = packages.get('')
    if not isinstance(root, dict):
        return
    emitted = set()
    for key in ('dependencies', 'devDependencies', 'optionalDependencies'):
        deps = root.get(key)
        if not isinstance(deps, dict):
            continue
        for name in islice(deps, 2000):
            if name in emitted or not _NPM_NAME.fullmatch(name):
                continue
            row = packages.get(f'node_modules/{name}')
            if not isinstance(row, dict) or row.get('link') or row.get('name', name) != name:
                continue
            version = _declared_version(row.get('version'))
            if version:
                emitted.add(name)
                yield name, version


class PackageAnalyzer(BaseAnalyzer):

    def supports(self, a):
        return a.complete and 200 <= a.status < 300 and _filename(a) in _MANIFESTS

    def analyze(self, a, emit):
        try:
            doc = json.loads(a.text())
        except (ValueError, RecursionError):
            return
        if not isinstance(doc, dict):
            return
        filename = _filename(a)
        resolutions = {}
        if filename == 'package-lock.json':
            packages = _npm_packages(doc)
            if packages is not None:
                self._emit_lockfile(filename, emit)
                resolutions = dict(_npm_direct_resolutions(packages))
        elif filename == 'composer.lock' and _composer_packages(doc):
            self._emit_lockfile(filename, emit)
        for name, version in resolutions.items():
            emit(name, version, 'likely', _LOCKFILE_SOURCE + 'Exact resolution of a direct npm dependency',
                 category(name, 'library'))
        for key in ('dependencies', 'devDependencies', 'require'):
            values = doc.get(key, {})
            if not isinstance(values, dict):
                continue
            for name, value in islice(values.items(), 2000):
                version = value.get('version') if isinstance(value, dict) else value
                if not isinstance(version, str) or name in resolutions:
                    continue
                emit(name, _declared_version(version), 'likely', 'Declared package dependency (not runtime proof)',
                     category(name, 'library'))

    @staticmethod
    def _emit_lockfile(filename, emit):
        name, _source_url, method = LOCKFILE_SIGNATURES[filename]
        emit(name, None, 'likely', _LOCKFILE_SOURCE + method, 'package_manager')
